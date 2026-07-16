## 2026-07-16 - Enforce Input Validation on Application Endpoints
**Vulnerability:** The application routes `/location_update` and `/image` were not utilizing existing security functions (`validate_webhook_payload` and `validate_file_content`) to validate incoming data, risking malformed data processing and insecure file uploads.
**Learning:** Security utilities were created in `security.py` but never imported or applied where the user input is actually received in the Flask routes in `port_forward.py`. Utilities are useless if they aren't actively invoked in the application layer.
**Prevention:** Always connect security utilities to input boundaries. Validate that the integration is present when writing or reviewing API endpoints.
