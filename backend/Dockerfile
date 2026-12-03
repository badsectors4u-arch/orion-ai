FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd -r -u 10001 orion
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY orion ./orion
USER orion
EXPOSE 8000
CMD ["uvicorn", "orion.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
