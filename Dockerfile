FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir numpy
COPY ordersketch_client.py libordersketch.so ./
ENTRYPOINT ["python3", "ordersketch_client.py"]
