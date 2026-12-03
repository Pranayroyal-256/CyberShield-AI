import hashlib
import math
import os
import uuid
from typing import Any, Dict, List
from fastapi import UploadFile
from app.core.config import get_settings

ALLOWED_EXTENSIONS = {
    ".pdf", ".txt", ".csv", ".json", ".log", ".xml", ".yml", ".yaml",
    ".doc", ".docx", ".xls", ".xlsx", ".zip", ".png", ".jpg", ".jpeg",
    ".exe", ".dll", ".ps1", ".sh", ".bat", ".js", ".py", ".eml",
}

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".sh", ".msi"}

MAGIC_SIGNATURES = [
    (b"MZ", "PE/DOS Executable (Windows MZ)"),
    (b"\x7fELF", "ELF Executable (Linux/Unix)"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP / Office OpenXML Archive"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"{", "JSON / Text Structure"),
]


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def _detect_magic_type(header: bytes) -> str:
    for sig, label in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label
    if header.lstrip().startswith((b"#!/", b"import ", b"<script", b"powershell")):
        return "Script / Source Code Text"
    if all(32 <= b <= 126 or b in (9, 10, 13) for b in header[:64]) and len(header) > 0:
        return "Plain Text / ASCII"
    return "Unrecognized / Binary Data"


async def safely_analyze_uploaded_file(upload: UploadFile) -> Dict[str, Any]:
    """
    Safely store an uploaded file under a random server-side UUID outside public
    directories, compute cryptographic hashes & static metadata without executing
    or exposing file contents, and delete the temporary file immediately.
    """
    settings = get_settings()
    original_name = os.path.basename(upload.filename or "unnamed_sample")
    _, ext = os.path.splitext(original_name.lower())

    if ext and ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"File extension '{ext}' is not in the permitted analysis allowlist.")

    temp_name = f"{uuid.uuid4().hex}.bin"
    temp_path = os.path.join(os.path.abspath(settings.UPLOAD_DIR), temp_name)

    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    total_bytes = 0
    sample_buffer = bytearray()

    try:
        with open(temp_path, "wb") as out_file:
            while True:
                chunk = await upload.read(65536)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > settings.MAX_UPLOAD_SIZE_BYTES:
                    raise ValueError(
                        f"File exceeds maximum allowed upload limit of {settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB."
                    )
                out_file.write(chunk)
                sha256.update(chunk)
                sha1.update(chunk)
                md5.update(chunk)
                if len(sample_buffer) < 262144:  # Cap entropy/magic buffer at 256 KB
                    needed = 262144 - len(sample_buffer)
                    sample_buffer.extend(chunk[:needed])

        if total_bytes == 0:
            raise ValueError("Uploaded file is empty (0 bytes).")

        header = bytes(sample_buffer[:64])
        detected_type = _detect_magic_type(header)
        entropy = _shannon_entropy(bytes(sample_buffer))

        indicators: List[Dict[str, Any]] = []

        # 1. Double extension masquerading (e.g., invoice.pdf.exe)
        parts = original_name.lower().split(".")
        if len(parts) >= 3 and f".{parts[-1]}" in EXECUTABLE_EXTENSIONS:
            indicators.append({
                "rule_id": "file_double_extension",
                "indicator_type": "double_extension_masquerading",
                "indicator_value": original_name,
                "why_it_matters": "Double extensions (such as .pdf.exe) deceive users into opening an executable disguised as a document.",
                "detection_method": "filename_structure_check",
                "evidence_quality": "heuristic",
                "confidence": "high",
                "recommended_action": "Quarantine the file and do not open or execute it.",
            })

        # 2. Extension vs magic-byte mismatch
        is_pe_or_elf = detected_type.startswith(("PE/DOS", "ELF"))
        if is_pe_or_elf and ext not in {".exe", ".dll", ".msi"}:
            indicators.append({
                "rule_id": "file_magic_extension_mismatch",
                "indicator_type": "magic_byte_extension_mismatch",
                "indicator_value": f"Extension '{ext or 'none'}' vs Magic '{detected_type}'",
                "why_it_matters": "File header magic bytes indicate a binary executable despite claiming a non-executable extension.",
                "detection_method": "magic_byte_verification",
                "evidence_quality": "structural_observation",
                "confidence": "high",
                "recommended_action": "Treat as potentially deceptive binary; inspect in an isolated malware sandbox if authorized.",
            })

        # 3. Executable / Script type warning
        if is_pe_or_elf or ext in EXECUTABLE_EXTENSIONS:
            indicators.append({
                "rule_id": "file_executable_or_script",
                "indicator_type": "executable_or_script_payload",
                "indicator_value": f"{ext or detected_type}",
                "why_it_matters": "Executable binaries and active scripts carry direct code-execution capability on host systems.",
                "detection_method": "magic_byte_and_extension_check",
                "evidence_quality": "structural_observation",
                "confidence": "high",
                "recommended_action": "Verify cryptographic signature and provenance before permitting execution.",
            })

        # 4. High Shannon entropy (packed/encrypted/obfuscated indicator)
        if entropy >= 7.2 and detected_type not in {"ZIP / Office OpenXML Archive", "PNG Image", "JPEG Image"}:
            indicators.append({
                "rule_id": "file_high_entropy",
                "indicator_type": "high_shannon_entropy",
                "indicator_value": f"{entropy} bits/byte",
                "why_it_matters": "High byte entropy outside standard compressed formats often indicates packing, encryption, or obfuscated payloads.",
                "detection_method": "shannon_entropy_analysis",
                "evidence_quality": "heuristic",
                "confidence": "medium",
                "recommended_action": "Perform static string/import inspection in a safe analysis environment.",
            })

        # 5. Embedded suspicious script patterns in text/script files (static byte scan only)
        lower_sample = bytes(sample_buffer[:65536]).lower()
        suspicious_script_tokens = [
            b"powershell -enc", b"invoke-expression", b"iex(", b"frombase64string",
            b"wscript.shell", b"cmd.exe /c", b"eval(atob(",
        ]
        found_tokens = [tok.decode("ascii") for tok in suspicious_script_tokens if tok in lower_sample]
        if found_tokens:
            indicators.append({
                "rule_id": "file_suspicious_script_tokens",
                "indicator_type": "suspicious_execution_pattern",
                "indicator_value": ", ".join(found_tokens[:4]),
                "why_it_matters": "Contains encoded or dynamic command-execution primitives commonly used in staged droppers.",
                "detection_method": "static_byte_signature_scan",
                "evidence_quality": "heuristic",
                "confidence": "high",
                "recommended_action": "Block execution and escalate to incident response if received unexpectedly.",
            })

        return {
            "filename": original_name,
            "extension": ext or "none",
            "size_bytes": total_bytes,
            "sha256": sha256.hexdigest(),
            "sha1": sha1.hexdigest(),
            "md5": md5.hexdigest(),
            "detected_magic_type": detected_type,
            "shannon_entropy": entropy,
            "content_exposed": False,
            "executed": False,
            "indicators": indicators,
        }
    finally:
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
