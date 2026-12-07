FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir aiohttp==3.11.11 \
    && useradd -m -u 1000 -s /usr/sbin/nologin app
COPY app.py /app/app.py
WORKDIR /app
USER app
EXPOSE 7681
CMD ["python3", "app.py"]
