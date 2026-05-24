from fastapi import FastAPI

from update_api import router


def create_app() -> FastAPI:
    app = FastAPI(
        title="CryptoniteAV Update Server",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )
    app.include_router(router, prefix="/v1")
    return app


app = create_app()
