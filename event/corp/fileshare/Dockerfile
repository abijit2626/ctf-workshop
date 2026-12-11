FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN useradd --create-home --uid 10001 app
COPY service.py /app/service.py
COPY files /app/files
WORKDIR /app
USER app
EXPOSE 10021
CMD ["python3", "/app/service.py"]
