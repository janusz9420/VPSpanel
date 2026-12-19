from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api/files", tags=["files"])


class FileWrite(BaseModel):
    path: str
    content: str


@router.get("")
def list_dir(path: str = "/home"):
    p = Path(path)
    if not p.exists() or not p.is_dir():
        raise HTTPException(status_code=404, detail=f"Directory not found: {path}")
    entries = []
    for item in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        entries.append({
            "name": item.name,
            "path": str(item),
            "is_dir": item.is_dir(),
            "size": item.stat().st_size if item.is_file() else 0,
        })
    return {"path": str(p), "entries": entries}


@router.get("/read")
def read_file(path: str):
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return {"path": str(p), "content": p.read_text(encoding="utf-8", errors="replace")}


@router.post("/write")
def write_file(payload: FileWrite):
    p = Path(payload.path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(payload.content, encoding="utf-8")
    return {"status": "saved", "path": str(p)}
