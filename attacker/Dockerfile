FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY payloads.py .
COPY recon.py .
COPY attacker_bot.py .
COPY agentic_attacker.py .
CMD ["sleep", "infinity"]
