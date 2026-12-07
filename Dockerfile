FROM python:3.12-slim
RUN useradd --create-home app && mkdir -p /data/archive && chown app /data/archive
WORKDIR /home/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app app.py labels.py ./
COPY --chown=app data ./data
COPY --chown=app examples ./examples
COPY --chown=app static ./static
USER app
ENV PORT=8080
CMD ["sh", "-c", "exec uvicorn app:app --host 0.0.0.0 --port ${PORT} --workers 1 --no-access-log"]
