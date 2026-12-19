from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.routers import containers, databases, dns, domains, email, files, server

app = FastAPI(title="VPS Panel", version="0.1.0")

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

app.include_router(domains.router)
app.include_router(dns.router)
app.include_router(databases.router)
app.include_router(email.router)
app.include_router(server.router)
app.include_router(containers.router)
app.include_router(files.router)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})
