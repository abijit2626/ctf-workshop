FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3 && useradd --create-home --uid 10003 app
COPY app.py /app/app.py
COPY templates /app/templates
WORKDIR /app
USER app
EXPOSE 10090
CMD ["python3", "/app/app.py"]
