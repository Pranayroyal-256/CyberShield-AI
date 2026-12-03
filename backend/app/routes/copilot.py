from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.core.security import get_current_user
from app.database.session import get_db
from app.models.copilot import CopilotConversation, CopilotMessage
from app.models.user import User
from app.services.copilot.assistant import generate_copilot_response

router = APIRouter(prefix="/api/assistant", tags=["AI Security Copilot"])


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=2000)
    conversation_id: Optional[int] = None
    scan_id: Optional[int] = None


@router.post("/chat")
async def copilot_chat(
    payload: ChatRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conv = None
    if payload.conversation_id is not None:
        conv = (
            db.query(CopilotConversation)
            .filter(
                CopilotConversation.id == payload.conversation_id,
                CopilotConversation.user_id == current_user.id,
            )
            .first()
        )
        if not conv:
            raise HTTPException(status_code=404, detail="Conversation not found.")
    else:
        conv = CopilotConversation(
            user_id=current_user.id,
            title=payload.message.strip()[:80],
        )
        db.add(conv)
        db.flush()

    user_msg = CopilotMessage(
        conversation_id=conv.id,
        role="user",
        content=payload.message.strip(),
        context_scan_id=payload.scan_id,
    )
    db.add(user_msg)

    ai_out = await generate_copilot_response(
        db=db,
        user=current_user,
        message=payload.message.strip(),
        scan_id=payload.scan_id,
    )

    assistant_msg = CopilotMessage(
        conversation_id=conv.id,
        role="assistant",
        content=ai_out["reply"],
        context_scan_id=ai_out["context_scan_id"],
    )
    db.add(assistant_msg)
    conv.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(conv)

    return {
        "conversation_id": conv.id,
        "mode": ai_out["mode"],
        "reply": ai_out["reply"],
        "context_scan_id": ai_out["context_scan_id"],
    }


@router.get("/conversations")
def list_conversations(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = (
        db.query(CopilotConversation)
        .filter(CopilotConversation.user_id == current_user.id)
        .order_by(CopilotConversation.updated_at.desc())
        .limit(30)
        .all()
    )
    return {
        "count": len(rows),
        "conversations": [
            {
                "id": c.id,
                "title": c.title,
                "created_at": c.created_at.isoformat(),
                "updated_at": c.updated_at.isoformat(),
            }
            for c in rows
        ],
    }


@router.get("/conversations/{conversation_id}")
def get_conversation(
    conversation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conv = (
        db.query(CopilotConversation)
        .filter(
            CopilotConversation.id == conversation_id,
            CopilotConversation.user_id == current_user.id,
        )
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found.")

    msgs = (
        db.query(CopilotMessage)
        .filter(CopilotMessage.conversation_id == conv.id)
        .order_by(CopilotMessage.created_at.asc())
        .all()
    )
    return {
        "id": conv.id,
        "title": conv.title,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "context_scan_id": m.context_scan_id,
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }
