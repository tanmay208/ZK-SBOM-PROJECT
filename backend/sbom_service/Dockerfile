FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d



WORKDIR /app

# Install shared dependencies first (layer caching)
COPY shared/requirements.txt /tmp/shared-requirements.txt
RUN pip install --no-cache-dir -r /tmp/shared-requirements.txt

# Copy shared library
COPY shared /app/shared

# Copy all service code to satisfy cross-imports
COPY sbom_service /app/sbom_service
COPY vulnerability_service /app/vulnerability_service
COPY policy_service /app/policy_service
COPY zkp_service /app/zkp_service
COPY verification_service /app/verification_service
ENV PYTHONPATH=/app
EXPOSE 8000

RUN useradd --system --uid 10001 --create-home appuser && chown -R appuser:appuser /app
USER appuser

CMD ["uvicorn", "sbom_service.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
