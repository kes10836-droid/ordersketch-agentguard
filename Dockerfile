FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends g++ && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml setup.py requirements.txt README.md LICENSE COMMERCIAL_LICENSE.md ordersketch_client.py ./
COPY native ./native
RUN pip install --no-cache-dir .
ENTRYPOINT ["ordersketch-agentguard"]
