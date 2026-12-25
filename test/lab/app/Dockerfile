FROM python:3.12-slim
WORKDIR /srv
COPY app.py worker.py ./
ENV PORT=8000 BIND=0.0.0.0
CMD ["python3", "app.py"]
