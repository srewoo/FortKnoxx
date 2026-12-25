"""Tool-calling loop over the LLM providers, with a hard budget and a ledger."""

from .budget import Budget, Ledger
from .loop import run_tool_loop
from .providers import ToolCallingUnsupported, model_caller
from .types import (
    LoopResult,
    Message,
    ModelCaller,
    ModelTurn,
    ToolArgs,
    ToolCall,
    ToolError,
    ToolResult,
    ToolSpec,
)

__all__ = [
    "Budget",
    "Ledger",
    "LoopResult",
    "Message",
    "ModelCaller",
    "ModelTurn",
    "ToolArgs",
    "ToolCall",
    "ToolCallingUnsupported",
    "ToolError",
    "ToolResult",
    "ToolSpec",
    "model_caller",
    "run_tool_loop",
]
