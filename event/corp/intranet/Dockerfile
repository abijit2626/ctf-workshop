FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir flask==3.0.3 gunicorn==23.0.0 \
    && useradd --create-home --uid 10002 app
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
COPY admin_files /app/admin_files
WORKDIR /app
USER app
EXPOSE 10080
CMD ["gunicorn", "-b", "0.0.0.0:10080", "-w", "1", "--threads", "8", "--timeout", "15", "--worker-tmp-dir", "/dev/shm", "app:app"]
