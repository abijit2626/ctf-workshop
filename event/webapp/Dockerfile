FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3 gunicorn==23.0.0
COPY app.py /app/app.py
COPY templates /app/templates
COPY static /app/static
WORKDIR /app
EXPOSE 5000
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "2", "--threads", "4", "--timeout", "15", "app:app"]
