FROM python:3.11-slim

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir flask

EXPOSE 80 23 5353/udp 7

CMD ["python", "scannerbait.py"]
