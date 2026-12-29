from fastapi import APIRouter, Depends

from app.deps import current_folder
from app.store import count, read

router = APIRouter()


@router.get("/files")
async def files(name: str):
    return read(name)


@router.get("/count/{owner}")
def counted(owner: int, folder: str = Depends(current_folder)):
    read(folder)
    return count(owner)
