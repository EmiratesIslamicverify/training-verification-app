FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRAINING_DB_PATH=/app/data/training.db

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy only application files — never local data/, databases, or secrets.
COPY app.py ./
COPY emirates-islamic-logo.png ./
COPY start_training_site.bat ./
COPY static ./static

RUN mkdir -p /app/data

EXPOSE 8000

CMD ["python", "app.py"]
