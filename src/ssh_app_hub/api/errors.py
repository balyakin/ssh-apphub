from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ssh_app_hub.core.security import create_request_id, redact_text

logger = logging.getLogger(__name__)


class AppHubError(Exception):
    """Описывает доменную ошибку приложения"""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int,
        details: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}
        super().__init__(message)

    def to_response(self, request_id: str) -> dict[str, Any]:
        """Преобразует ошибку в API response body"""

        redacted_message = redact_text(self.message)
        safe_message = redacted_message if redacted_message is not None else "Internal error"
        return {
            "error": {
                "code": self.code,
                "message": safe_message,
                "details": self.details,
                "request_id": request_id,
            }
        }


def install_error_handlers(app: FastAPI) -> None:
    """Подключает обработчики ошибок FastAPI"""

    @app.exception_handler(AppHubError)
    async def apphub_error_handler(request: Request, exc: AppHubError) -> JSONResponse:
        request_id = request.state.request_id
        return JSONResponse(status_code=exc.status_code, content=exc.to_response(request_id))

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        request_id = request.state.request_id
        errors = json.loads(json.dumps(exc.errors(), default=str))
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request validation failed",
                    "details": {"errors": errors},
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(Exception)
    async def internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
        try:
            request_id = request.state.request_id
        except AttributeError:
            request_id = create_request_id()
        logger.exception("internal_error", extra={"request_id": request_id})
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "Internal error",
                    "details": {},
                    "request_id": request_id,
                }
            },
        )
