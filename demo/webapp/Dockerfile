FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir flask==3.0.3 \
    && useradd -r -u 10001 -s /usr/sbin/nologin app
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
WORKDIR /app
USER app
EXPOSE 5000
CMD ["python3", "app.py"]
