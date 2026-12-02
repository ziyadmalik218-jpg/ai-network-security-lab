FROM python:3.12-slim

WORKDIR /app

COPY deploy_rule.py /app/defense/deploy_rule.py

ENV PYTHONUNBUFFERED=1

EXPOSE 8090

CMD ["python3", "defense/deploy_rule.py", "--serve"]
