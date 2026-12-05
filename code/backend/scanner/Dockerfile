# Scanner image: backend code + scan tools. Build context is ./backend
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*
# Later steps add: whatweb, nuclei, httpx, subfinder, katana, ffuf, sqlmap, dalfox...
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY orion ./orion
