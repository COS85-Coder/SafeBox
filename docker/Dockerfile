# Tools live in the image because the container never has a network.
# If your project needs other packages, add them to the pip line and rebuild.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pytest ruff
RUN mkdir /workspace && chown 10001:10001 /workspace
WORKDIR /workspace
