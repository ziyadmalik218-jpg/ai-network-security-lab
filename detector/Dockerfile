FROM python:3.12-slim

WORKDIR /app

COPY daemon.py .
COPY log_parser.py .
COPY event_filter.py .
COPY delivery_worker.py .

CMD ["python", "-u", "daemon.py"]
