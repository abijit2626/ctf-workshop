FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir flask==3.0.3 gunicorn==23.0.0 cryptography==44.0.0 \
    && useradd -r -u 10001 -s /usr/sbin/nologin app
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
WORKDIR /app
USER app
EXPOSE 5000
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "2", "--threads", "4", "--timeout", "15", "--worker-tmp-dir", "/dev/shm", "app:app"]
