"""Pydantic request models (input validation at the API boundary)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ActionRequestIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    resource: str = Field(default="", max_length=256)
    arguments: dict[str, Any] = Field(default_factory=dict)
    destination: str = Field(default="internal", max_length=512)
    data_labels: list[Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]] = Field(default_factory=list, max_length=4)


class ApprovalDecisionIn(BaseModel):
    reason: str = Field(default="", max_length=1000)


class AgentIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    role: str = Field(min_length=1, max_length=32)
    description: str = Field(default="", max_length=500)


class AgentPatch(BaseModel):
    status: Literal["active", "disabled"]


class ToolIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    description: str = Field(default="", max_length=500)
    sensitivity: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    destructive: bool = False
    enabled: bool = True


class ToolPatch(BaseModel):
    enabled: bool


class PolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9-]*$")
    rule: dict[str, Any]
    priority: int = Field(default=100, ge=0, le=10000)
    enabled: bool = True


class PolicyPatch(BaseModel):
    rule: dict[str, Any] | None = None
    priority: int | None = Field(default=None, ge=0, le=10000)
    enabled: bool | None = None
