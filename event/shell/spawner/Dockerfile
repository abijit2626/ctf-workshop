FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir docker==7.1.0
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 7682
CMD ["python3", "app.py"]
