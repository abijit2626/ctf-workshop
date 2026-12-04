FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3 pyyaml==6.0.2
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
WORKDIR /app
EXPOSE 8000
CMD ["python3", "app.py"]
