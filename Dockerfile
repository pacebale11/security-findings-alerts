FROM python:3.12-slim
WORKDIR /app
COPY secalerts ./secalerts
COPY config.example.toml ./config.example.toml
# Mount your config at /app/config.toml and a volume at /app/state to keep history.
VOLUME ["/app/state"]
ENV PYTHONUNBUFFERED=1
# INTERVAL_MINUTES=0 runs once and exits (for cron); otherwise loops forever.
ENV INTERVAL_MINUTES=30
CMD ["sh", "-c", "while true; do python -m secalerts; [ \"$INTERVAL_MINUTES\" = 0 ] && exit 0; sleep $((INTERVAL_MINUTES*60)); done"]
