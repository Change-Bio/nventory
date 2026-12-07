/**
 * apriltag_detector.js — Real-time in-browser `tag36h11` AprilTag Computer Vision Detector
 * and Spatial Inventory Scene Evaluator for nventory.
 *
 * Pipeline:
 *   1. Luminance greyscale + 1-pass integral image
 *   2. Local box-mean adaptive thresholding (handles uneven lab & fridge lighting)
 *   3. Connected-component boundary tracing & 4-extremal-corner quad extraction
 *   4. Closed-form 8-DOF projective homography sampling over the 8x8 tag grid
 *      (1-cell black border + 6x6 36-bit payload)
 *   5. Dual-18-bit 4-rotation lookup table with Hamming distance <= 2 error correction
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.AprilTagEngine = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const TWO_POW_18 = 262144; // 2^18

  function popcount32(x) {
    x = x - ((x >>> 1) & 0x55555555);
    x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
    return (((x + (x >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
  }

  /**
   * Split a 36-bit integer (0 .. 2^36-1) into two 18-bit unsigned integers [hi18, lo18].
   */
  function split36(code36) {
    const num = Number(code36);
    const hi18 = Math.floor(num / TWO_POW_18) >>> 0;
    const lo18 = (num % TWO_POW_18) >>> 0;
    return [hi18, lo18];
  }

  function combine36(hi18, lo18) {
    return (hi18 >>> 0) * TWO_POW_18 + (lo18 >>> 0);
  }

  function getBit6x6(hi18, lo18, r, c) {
    const idx = r * 6 + c;
    if (idx < 18) {
      return (hi18 >>> (17 - idx)) & 1;
    }
    return (lo18 >>> (35 - idx)) & 1;
  }

  function rotatePair36(hi18, lo18, quarterTurnsCw) {
    const turns = ((quarterTurnsCw % 4) + 4) % 4;
    if (turns === 0) return [hi18, lo18];
    let outHi = 0;
    let outLo = 0;
    for (let r = 0; r < 6; r++) {
      for (let c = 0; c < 6; c++) {
        const bit = getBit6x6(hi18, lo18, r, c);
        if (!bit) continue;
        let nr = r;
        let nc = c;
        if (turns === 1) {
          nr = c;
          nc = 5 - r;
        } else if (turns === 2) {
          nr = 5 - r;
          nc = 5 - c;
        } else {
          nr = 5 - c;
          nc = r;
        }
        const nIdx = nr * 6 + nc;
        if (nIdx < 18) {
          outHi |= 1 << (17 - nIdx);
        } else {
          outLo |= 1 << (35 - nIdx);
        }
      }
    }
    return [outHi >>> 0, outLo >>> 0];
  }

  class Tag36h11Detector {
    constructor(codes36bit) {
      this.codes = Array.isArray(codes36bit) ? codes36bit : [];
      this.exactMap = new Map();
      this.rotatedTable = [];

      for (let tagId = 0; tagId < this.codes.length; tagId++) {
        const [hi0, lo0] = split36(this.codes[tagId]);
        for (let rot = 0; rot < 4; rot++) {
          const [rHi, rLo] = rotatePair36(hi0, lo0, rot);
          const key = combine36(rHi, rLo);
          this.exactMap.set(key, { tag_id: tagId, rotation: rot, hamming: 0 });
          this.rotatedTable.push({ hi: rHi, lo: rLo, tag_id: tagId, rotation: rot });
        }
      }
    }

    decodePair(hi18, lo18, maxHamming = 2) {
      const key = combine36(hi18, lo18);
      const exact = this.exactMap.get(key);
      if (exact) return exact;
      if (maxHamming <= 0) return null;

      let bestH = maxHamming + 1;
      let bestMatch = null;
      for (let i = 0; i < this.rotatedTable.length; i++) {
        const entry = this.rotatedTable[i];
        const h = popcount32(hi18 ^ entry.hi) + popcount32(lo18 ^ entry.lo);
        if (h < bestH) {
          bestH = h;
          bestMatch = entry;
          if (h === 1) break;
        }
      }
      if (bestMatch && bestH <= maxHamming) {
        return {
          tag_id: bestMatch.tag_id,
          rotation: bestMatch.rotation,
          hamming: bestH,
        };
      }
      return null;
    }

    decodeBits(code36, maxHamming = 2) {
      const [hi18, lo18] = split36(code36);
      return this.decodePair(hi18, lo18, maxHamming);
    }

    /**
     * Compute closed-form projective homography mapping unit square (s, t) in [0, 1]^2
     * to clockwise quadrilateral corners [p0, p1, p2, p3].
     */
    static computeHomography(p0, p1, p2, p3) {
      const x0 = p0.x, y0 = p0.y;
      const x1 = p1.x, y1 = p1.y;
      const x2 = p2.x, y2 = p2.y;
      const x3 = p3.x, y3 = p3.y;

      const dx1 = x1 - x2, dx2 = x3 - x2;
      const dy1 = y1 - y2, dy2 = y3 - y2;
      const sx = x0 - x1 + x2 - x3;
      const sy = y0 - y1 + y2 - y3;

      const det = dx1 * dy2 - dx2 * dy1;
      if (Math.abs(det) < 1e-6) return null;

      const g = (sx * dy2 - sy * dx2) / det;
      const h = (dx1 * sy - dy1 * sx) / det;
      const a = x1 - x0 + g * x1;
      const b = x3 - x0 + h * x3;
      const c = x0;
      const d = y1 - y0 + g * y1;
      const e = y3 - y0 + h * y3;
      const f = y0;

      return { a, b, c, d, e, f, g, h };
    }

    static projectPoint(H, s, t) {
      const denom = H.g * s + H.h * t + 1.0;
      return {
        x: (H.a * s + H.b * t + H.c) / denom,
        y: (H.d * s + H.e * t + H.f) / denom,
      };
    }

    /**
     * Sample the 8x8 tag36h11 grid inside quad [p0, p1, p2, p3] on `gray` (w x h)
     * and decode its 36-bit payload.
     */
    sampleAndDecodeQuad(gray, w, h, corners, maxHamming = 2) {
      const H = Tag36h11Detector.computeHomography(corners[0], corners[1], corners[2], corners[3]);
      if (!H) return null;

      const sampleAt = (s, t) => {
        const pt = Tag36h11Detector.projectPoint(H, s, t);
        const ix = Math.round(pt.x);
        const iy = Math.round(pt.y);
        if (ix < 0 || ix >= w || iy < 0 || iy >= h) return -1;
        return gray[iy * w + ix];
      };

      const cellValues = new Float32Array(64);
      const offsets = [-0.18, 0.0, 0.18];

      for (let r = 0; r < 8; r++) {
        for (let c = 0; c < 8; c++) {
          let sum = 0;
          let count = 0;
          for (let oy = 0; oy < 3; oy++) {
            for (let ox = 0; ox < 3; ox++) {
              const s = (c + 0.5 + offsets[ox]) / 8.0;
              const t = (r + 0.5 + offsets[oy]) / 8.0;
              const v = sampleAt(s, t);
              if (v >= 0) {
                sum += v;
                count++;
              }
            }
          }
          if (count === 0) return null;
          cellValues[r * 8 + c] = sum / count;
        }
      }

      // Outer ring (28 cells) must be the black tag border
      let borderSum = 0;
      let borderCount = 0;
      const innerVals = [];
      for (let r = 0; r < 8; r++) {
        for (let c = 0; c < 8; c++) {
          const v = cellValues[r * 8 + c];
          if (r === 0 || r === 7 || c === 0 || c === 7) {
            borderSum += v;
            borderCount++;
          } else {
            innerVals.push(v);
          }
        }
      }
      const borderMean = borderSum / borderCount;

      // Sort inner 36 values to find bright reference
      const sortedInner = innerVals.slice().sort((a, b) => b - a);
      const brightMean =
        (sortedInner[0] + sortedInner[1] + sortedInner[2] + sortedInner[3] + sortedInner[4]) / 5.0;

      const contrast = brightMean - borderMean;
      if (contrast < 22) return null;

      const bitThreshold = borderMean + contrast * 0.48;

      // Check that at least 24 of the 28 border cells are below bitThreshold
      let darkBorderCells = 0;
      for (let r = 0; r < 8; r++) {
        for (let c = 0; c < 8; c++) {
          if (r === 0 || r === 7 || c === 0 || c === 7) {
            if (cellValues[r * 8 + c] < bitThreshold + contrast * 0.12) {
              darkBorderCells++;
            }
          }
        }
      }
      if (darkBorderCells < 24) return null;

      // Also check that the outer quiet zone is lighter than the black border when inside frame
      const qzCoords = [
        [-0.08, 0.25], [-0.08, 0.5], [-0.08, 0.75],
        [1.08, 0.25], [1.08, 0.5], [1.08, 0.75],
        [0.25, -0.08], [0.5, -0.08], [0.75, -0.08],
        [0.25, 1.08], [0.5, 1.08], [0.75, 1.08],
      ];
      let qzSum = 0;
      let qzCount = 0;
      for (let i = 0; i < qzCoords.length; i++) {
        const v = sampleAt(qzCoords[i][0], qzCoords[i][1]);
        if (v >= 0) {
          qzSum += v;
          qzCount++;
        }
      }
      if (qzCount >= 6 && qzSum / qzCount < borderMean + 10) {
        return null;
      }

      // Extract 36-bit payload into (hi18, lo18)
      let hi18 = 0;
      let lo18 = 0;
      for (let r = 0; r < 6; r++) {
        for (let c = 0; c < 6; c++) {
          const v = cellValues[(r + 1) * 8 + (c + 1)];
          if (v > bitThreshold) {
            const bitIdx = r * 6 + c;
            if (bitIdx < 18) {
              hi18 |= 1 << (17 - bitIdx);
            } else {
              lo18 |= 1 << (35 - bitIdx);
            }
          }
        }
      }

      const effectiveMaxH = contrast > 45 ? maxHamming : Math.min(1, maxHamming);
      const match = this.decodePair(hi18 >>> 0, lo18 >>> 0, effectiveMaxH);
      if (!match) return null;

      const center = Tag36h11Detector.projectPoint(H, 0.5, 0.5);
      return {
        tag_id: match.tag_id,
        rotation: match.rotation,
        hamming: match.hamming,
        contrast: Math.round(contrast),
        corners: corners,
        x: center.x,
        y: center.y,
        cx: center.x / w,
        cy: center.y / h,
      };
    }

    /**
     * Fit a clockwise 4-corner quadrilateral to a set of boundary points (xs, ys).
     */
    static fitQuadToBoundary(xs, ys) {
      const n = xs.length;
      if (n < 12) return null;

      let sumX = 0;
      let sumY = 0;
      for (let i = 0; i < n; i++) {
        sumX += xs[i];
        sumY += ys[i];
      }
      const cx = sumX / n;
      const cy = sumY / n;

      // 1. Corner v0: boundary point farthest from centroid
      let i0 = 0;
      let maxD0 = -1;
      for (let i = 0; i < n; i++) {
        const dx = xs[i] - cx;
        const dy = ys[i] - cy;
        const d2 = dx * dx + dy * dy;
        if (d2 > maxD0) {
          maxD0 = d2;
          i0 = i;
        }
      }
      const x0 = xs[i0], y0 = ys[i0];

      // 2. Corner v2: boundary point farthest from v0 (opposite diagonal corner)
      let i2 = 0;
      let maxD2 = -1;
      for (let i = 0; i < n; i++) {
        const dx = xs[i] - x0;
        const dy = ys[i] - y0;
        const d2 = dx * dx + dy * dy;
        if (d2 > maxD2) {
          maxD2 = d2;
          i2 = i;
        }
      }
      const x2 = xs[i2], y2 = ys[i2];

      // 3. Corners v1 & v3: points with maximum positive and negative perpendicular distance to v0->v2
      const vx = x2 - x0;
      const vy = y2 - y0;
      if (vx * vx + vy * vy < 36) return null;

      let i1 = -1, i3 = -1;
      let maxPos = 0, minNeg = 0;
      for (let i = 0; i < n; i++) {
        const cross = (xs[i] - x0) * vy - (ys[i] - y0) * vx;
        if (cross > maxPos) {
          maxPos = cross;
          i1 = i;
        } else if (cross < minNeg) {
          minNeg = cross;
          i3 = i;
        }
      }
      if (i1 < 0 || i3 < 0) return null;

      const rawCorners = [
        { x: xs[i0], y: ys[i0] },
        { x: xs[i1], y: ys[i1] },
        { x: xs[i2], y: ys[i2] },
        { x: xs[i3], y: ys[i3] },
      ];

      // Sort corners clockwise around centroid (screen coordinates: y down)
      rawCorners.sort((a, b) => Math.atan2(a.y - cy, a.x - cx) - Math.atan2(b.y - cy, b.x - cx));

      // Check minimum edge length
      for (let k = 0; k < 4; k++) {
        const nxt = rawCorners[(k + 1) % 4];
        const dx = nxt.x - rawCorners[k].x;
        const dy = nxt.y - rawCorners[k].y;
        if (dx * dx + dy * dy < 64) return null;
      }

      return rawCorners;
    }

    /**
     * Detect all tag36h11 AprilTags in an ImageData object `{ data, width, height }`.
     */
    detect(imageData, options = {}) {
      const w = imageData.width;
      const h = imageData.height;
      const rgba = imageData.data;
      const maxHamming = options.maxHamming !== undefined ? options.maxHamming : 2;

      const gray = new Uint8Array(w * h);
      for (let i = 0, p = 0; i < w * h; i++, p += 4) {
        gray[i] = (77 * rgba[p] + 150 * rgba[p + 1] + 29 * rgba[p + 2]) >> 8;
      }

      // Build integral image (w+1) x (h+1)
      const iw = w + 1;
      const integral = new Int32Array(iw * (h + 1));
      for (let y = 0; y < h; y++) {
        let rowSum = 0;
        const prevRowOffset = y * iw;
        const curRowOffset = (y + 1) * iw;
        const grayRowOffset = y * w;
        for (let x = 0; x < w; x++) {
          rowSum += gray[grayRowOffset + x];
          integral[curRowOffset + x + 1] = integral[prevRowOffset + x + 1] + rowSum;
        }
      }

      // Adaptive threshold mask
      const rad = Math.max(7, Math.min(24, Math.round(Math.min(w, h) / 26)));
      const delta = 7;
      const darkMask = new Uint8Array(w * h);

      for (let y = 0; y < h; y++) {
        const y0 = Math.max(0, y - rad);
        const y1 = Math.min(h, y + rad + 1);
        const r0 = y0 * iw;
        const r1 = y1 * iw;
        const spanY = y1 - y0;
        const gRow = y * w;
        for (let x = 0; x < w; x++) {
          const x0 = Math.max(0, x - rad);
          const x1 = Math.min(w, x + rad + 1);
          const area = (x1 - x0) * spanY;
          const sum = integral[r1 + x1] - integral[r0 + x1] - integral[r1 + x0] + integral[r0 + x0];
          if (gray[gRow + x] * area < sum - delta * area) {
            darkMask[gRow + x] = 1;
          }
        }
      }

      // Connected components over darkMask
      const visited = new Uint8Array(w * h);
      const qx = new Int32Array(w * h);
      const qy = new Int32Array(w * h);
      const byTagId = new Map();

      for (let sy = 1; sy < h - 1; sy++) {
        for (let sx = 1; sx < w - 1; sx++) {
          const sIdx = sy * w + sx;
          if (!darkMask[sIdx] || visited[sIdx]) continue;

          let head = 0;
          let tail = 0;
          qx[tail] = sx;
          qy[tail] = sy;
          tail++;
          visited[sIdx] = 1;

          let minX = sx, maxX = sx, minY = sy, maxY = sy;
          const bxs = [];
          const bys = [];

          while (head < tail) {
            const cx = qx[head];
            const cy = qy[head];
            head++;

            if (cx < minX) minX = cx;
            if (cx > maxX) maxX = cx;
            if (cy < minY) minY = cy;
            if (cy > maxY) maxY = cy;

            const idx = cy * w + cx;
            const nUp = cy > 0 ? darkMask[idx - w] : 0;
            const nDown = cy < h - 1 ? darkMask[idx + w] : 0;
            const nLeft = cx > 0 ? darkMask[idx - 1] : 0;
            const nRight = cx < w - 1 ? darkMask[idx + 1] : 0;

            if (!nUp || !nDown || !nLeft || !nRight) {
              bxs.push(cx);
              bys.push(cy);
            }

            // 4-connected + diagonal neighbours so thin rotated borders stay connected
            for (let dy = -1; dy <= 1; dy++) {
              const ny = cy + dy;
              if (ny <= 0 || ny >= h - 1) continue;
              const nRow = ny * w;
              for (let dx = -1; dx <= 1; dx++) {
                if (dx === 0 && dy === 0) continue;
                const nx = cx + dx;
                if (nx <= 0 || nx >= w - 1) continue;
                const nIdx = nRow + nx;
                if (darkMask[nIdx] && !visited[nIdx]) {
                  visited[nIdx] = 1;
                  qx[tail] = nx;
                  qy[tail] = ny;
                  tail++;
                }
              }
            }
          }

          const bw = maxX - minX + 1;
          const bh = maxY - minY + 1;
          if (bw < 14 || bh < 14 || bw > w * 0.92 || bh > h * 0.92) continue;
          const aspect = bw / bh;
          if (aspect < 0.28 || aspect > 3.6) continue;
          const boxArea = bw * bh;
          if (tail < boxArea * 0.08 || tail > boxArea * 0.94) continue;

          // Try candidate quads: first from extremal boundary vertices, then slightly expanded for rounded/blurred corners, then axis-aligned bbox
          const candidates = [];
          const fitted = Tag36h11Detector.fitQuadToBoundary(bxs, bys);
          if (fitted) {
            candidates.push(fitted);
            const fcx = (fitted[0].x + fitted[1].x + fitted[2].x + fitted[3].x) * 0.25;
            const fcy = (fitted[0].y + fitted[1].y + fitted[2].y + fitted[3].y) * 0.25;
            candidates.push(
              fitted.map((p) => ({
                x: fcx + (p.x - fcx) * 1.04,
                y: fcy + (p.y - fcy) * 1.04,
              }))
            );
          }
          candidates.push([
            { x: minX, y: minY },
            { x: maxX + 1, y: minY },
            { x: maxX + 1, y: maxY + 1 },
            { x: minX, y: maxY + 1 },
          ]);

          for (let cIdx = 0; cIdx < candidates.length; cIdx++) {
            const det = this.sampleAndDecodeQuad(gray, w, h, candidates[cIdx], maxHamming);
            if (det) {
              const prev = byTagId.get(det.tag_id);
              if (!prev || det.hamming < prev.hamming || (det.hamming === prev.hamming && det.contrast > prev.contrast)) {
                byTagId.set(det.tag_id, det);
              }
              break;
            }
          }
        }
      }

      return Array.from(byTagId.values()).sort((a, b) => a.tag_id - b.tag_id);
    }
  }

  return {
    Tag36h11Detector,
    split36,
    combine36,
    rotatePair36,
    popcount32,
  };
});
