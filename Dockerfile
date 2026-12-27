FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY ordersketch_client.py libordersketch.so ./
ENTRYPOINT ["python3", "ordersketch_client.py"]
