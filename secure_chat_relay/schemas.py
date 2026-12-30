"""Request and response schemas for chat authentication."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

import base64
import binascii
from typing import Literal

from pydantic import model_validator
from uuid import UUID


class RegisterRequest(BaseModel):
    """New account details."""

    username: str = Field(
        min_length=3,
        max_length=32,
        pattern=r"^[A-Za-z0-9_.-]+$",
    )
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        """Make usernames case-insensitive."""

        return value.lower()


class LoginRequest(BaseModel):
    """Credentials used to obtain a bearer token."""

    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        return value.lower()


class UserResponse(BaseModel):
    """Public account fields returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    created_at: datetime


class TokenResponse(BaseModel):
    """Bearer token returned after successful login."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int

from typing import Literal


class DeviceRegistrationRequest(BaseModel):
    """Device type requested by the authenticated account."""

    device_type: Literal["web"] = "web"


class DeviceResponse(BaseModel):
    """Public information about a registered device."""

    model_config = ConfigDict(from_attributes=True)

    user_id: str
    device_id: int
    device_type: str
    registered: bool
    enabled: bool
    created_at: datetime
def _decode_base64(value: str, label: str) -> bytes:
    """Decode standard Base64 and return a useful validation error."""

    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} must be valid standard Base64") from exc


class CompositeIdentityInput(BaseModel):
    """Public account identity used by this SDK's protocol profile."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    version: Literal[1]
    x25519_public_key: str = Field(alias="x25519PublicKey")
    ed25519_public_key: str = Field(alias="ed25519PublicKey")

    @model_validator(mode="after")
    def validate_public_keys(self) -> "CompositeIdentityInput":
        """Check that both public identity keys decode to 32 bytes."""

        for label, value in (
            ("x25519PublicKey", self.x25519_public_key),
            ("ed25519PublicKey", self.ed25519_public_key),
        ):
            if len(_decode_base64(value, label)) != 32:
                raise ValueError(f"{label} must decode to exactly 32 bytes")

        return self


class IdentityPublishRequest(BaseModel):
    """Public identity and per-install registration ID."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    registration_id: int = Field(
        alias="registrationId",
        ge=1,
        le=65535,
    )
    identity_type: Literal["aci", "pni"] = Field(
        default="aci",
        alias="identityType",
    )
    identity: CompositeIdentityInput


class PublicPreKeyInput(BaseModel):
    """One public prekey from the browser SDK."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    key_type: Literal[
        "ecPreKey",
        "ecSignedPreKey",
        "kemOneTimePreKey",
        "kemLastResortPreKey",
    ] = Field(alias="type")
    key_id: int = Field(alias="keyId", ge=0, le=2_147_483_647)
    public_key: str = Field(alias="publicKey", min_length=8, max_length=5000)
    signature: str | None = Field(default=None, max_length=256)

    @model_validator(mode="after")
    def validate_key_material(self) -> "PublicPreKeyInput":
        """Check public-key and signature encoding and expected byte lengths."""

        expected_public_bytes = (
            32 if self.key_type.startswith("ec") else 1569
        )
        actual_public_bytes = len(
            _decode_base64(self.public_key, "publicKey")
        )

        if actual_public_bytes != expected_public_bytes:
            raise ValueError(
                f"{self.key_type} publicKey must decode to "
                f"{expected_public_bytes} bytes"
            )

        signature_required = self.key_type != "ecPreKey"

        if signature_required and self.signature is None:
            raise ValueError(f"{self.key_type} requires a signature")

        if self.signature is not None:
            actual_signature_bytes = len(
                _decode_base64(self.signature, "signature")
            )
            if actual_signature_bytes != 64:
                raise ValueError("signature must decode to exactly 64 bytes")

        return self


class PreKeyBatchRequest(BaseModel):
    """A batch of public prekeys uploaded by one authenticated device."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    identity_type: Literal["aci", "pni"] = Field(
        default="aci",
        alias="identityType",
    )
    keys: list[PublicPreKeyInput] = Field(min_length=1, max_length=300)


class IdentityStoredResponse(BaseModel):
    identity_type: str
    registration_id: int
    stored: bool


class PreKeyBatchResponse(BaseModel):
    identity_type: str
    uploaded: int
    total_for_device: int

class PreKeyStatusResponse(BaseModel):
    """Counts of public prekeys available to the authenticated device."""

    identity_type: Literal["aci", "pni"]
    device_id: int
    available_ec_prekeys: int
    available_kem_one_time_prekeys: int
    max_ec_prekey_id: int
    max_kem_one_time_prekey_id: int
    has_ec_signed_prekey: bool
    has_kem_last_resort_prekey: bool
    total_for_device: int

class BundleKeyResponse(BaseModel):
    """Public key data returned in a prekey bundle."""

    model_config = ConfigDict(populate_by_name=True)

    key_id: int = Field(alias="keyId")
    public_key: str = Field(alias="publicKey")
    signature: str | None = None


class PreKeyBundleResponse(BaseModel):
    """Public data a client needs to start an encrypted session."""

    model_config = ConfigDict(populate_by_name=True)
    user_id: str = Field(alias="userId")
    registration_id: int = Field(alias="registrationId")
    device_id: int = Field(alias="deviceId")
    identity: CompositeIdentityInput
    ec_signed_pre_key: BundleKeyResponse = Field(alias="ecSignedPreKey")
    ec_one_time_pre_key: BundleKeyResponse | None = Field(
        default=None,
        alias="ecOneTimePreKey",
    )
    kem_last_resort_pre_key: BundleKeyResponse | None = Field(
        default=None,
        alias="kemLastResortPreKey",
    )
    kem_one_time_pre_key: BundleKeyResponse | None = Field(
        default=None,
        alias="kemOneTimePreKey",
    )
class SendEnvelopeRequest(BaseModel):
    """Ciphertext and destination for one relay mailbox message."""

    model_config = ConfigDict(extra="forbid")

    recipient_username: str = Field(min_length=3, max_length=32)
    client_message_id: UUID
    ciphertext: str = Field(min_length=4, max_length=100_000)

    @field_validator("recipient_username")
    @classmethod
    def normalize_recipient_username(cls, value: str) -> str:
        return value.lower()

    @field_validator("ciphertext")
    @classmethod
    def validate_ciphertext_base64(cls, value: str) -> str:
        decoded = _decode_base64(value, "ciphertext")
        if not decoded or len(decoded) > 64 * 1024:
            raise ValueError("ciphertext must decode to between 1 and 65536 bytes")
        return value


class SendEnvelopeResponse(BaseModel):
    message_id: str
    accepted_at: datetime
    expires_at: datetime


class InboxEnvelopeResponse(BaseModel):
    sender_user_id: str
    message_id: str
    client_message_id: str
    sender_username: str
    sender_device_id: int
    ciphertext: str
    created_at: datetime


class AcknowledgeEnvelopeResponse(BaseModel):
    message_id: str
    acknowledged: bool
class PublicIdentityResponse(BaseModel):
    """Public identity for a registered device."""

    model_config = ConfigDict(populate_by_name=True)

    user_id: str = Field(alias="userId")
    device_id: int = Field(alias="deviceId")
    identity_type: str = Field(alias="identityType")
    identity: CompositeIdentityInput

class ChatMetadataIndicatorResponse(BaseModel):
    category: str
    severity: Literal["low", "medium", "high"]
    confidence: float
    description: str
    evidence: dict[str, int]


class ChatMetadataSummaryResponse(BaseModel):
    window_seconds: int
    counts: dict[str, int]
    indicators: list[ChatMetadataIndicatorResponse]