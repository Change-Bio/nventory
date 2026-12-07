# Third-Party Notices

nventory is released under the MIT License (see `LICENSE`).
It includes or uses the following third-party material, under the terms given here.

## Included in this repository

### AprilTag `tag36h11` tag family (`data/apriltag_36h11_codes.json`)

The 587 `tag36h11` code words come from the AprilTag library, <https://github.com/AprilRobotics/apriltag>.
`static/apriltag_detector.js` and `labels.py` are implementations written for this project that use these code words, rather than copies of AprilTag source code.
The code words are distributed under the following licence.

```
BSD 2-Clause License

Copyright (C) 2013-2016, The Regents of The University of Michigan.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

The views and conclusions contained in the software and documentation are those
of the authors and should not be interpreted as representing official policies,
either expressed or implied, of the Regents of The University of Michigan.
```

### GHS hazard pictograms (`data/ghs_pictograms.json`)

The pictograms of the United Nations Globally Harmonized System of Classification and Labelling of Chemicals (GHS), as adopted in the EU CLP Regulation, are published by UNECE for unrestricted use and are treated here as public domain.

## Loaded at runtime, not redistributed

### Fonts

`static/index.html` loads these typefaces from Google Fonts, each under the SIL Open Font License 1.1 (<https://openfontlicense.org>).

- Inter, by Rasmus Andersson
- Manrope, by Mikhail Sharanda
- JetBrains Mono, by JetBrains

## Installed from `requirements.txt` (and present in the Docker image)

| Package | Licence |
| --- | --- |
| Starlette | BSD-3-Clause |
| Uvicorn | BSD-3-Clause |
| PyJWT | MIT |
| cryptography (via `pyjwt[crypto]`) | Apache-2.0 or BSD-3-Clause |
| AnyIO | MIT |
| HTTPX | BSD-3-Clause |
| openpyxl | MIT |
