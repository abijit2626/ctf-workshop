FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3 && useradd --create-home --uid 10002 app
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
COPY admin_files /app/admin_files
WORKDIR /app
USER app
EXPOSE 10080
CMD ["python3", "/app/app.py"]
