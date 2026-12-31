# Intentionally insecure image -> Trivy. Old base, runs as root, no healthcheck.
FROM python:3.9.0

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .

# No USER directive: the container runs as root.
EXPOSE 5000
CMD ["python", "vulnerable_app.py"]
