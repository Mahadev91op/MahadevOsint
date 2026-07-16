from pathlib import Path
from typing import Dict, Any, Optional

def generate_qr_code(
    data: str,
    output_path: Path,
    format_type: str = "png",
    fill_color: str = "black",
    back_color: str = "white"
) -> Dict[str, Any]:
    import qrcode
    import qrcode.image.svg
    
    format_type = format_type.strip().lower()
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    try:
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=10,
            border=4,
        )
        qr.add_data(data)
        qr.make(fit=True)

        if format_type == "svg":
            factory = qrcode.image.svg.SvgPathImage
            img = qr.make_image(image_factory=factory)
            img.save(output_path)
        else:
            img = qr.make_image(fill_color=fill_color, back_color=back_color)
            img.save(output_path)
            
        return {
            "success": True,
            "data_encoded": data,
            "file_path": str(output_path.resolve()),
            "format": format_type
        }
    except Exception as e:
        return {
            "success": False,
            "error": f"Failed to generate QR code: {e}"
        }

def make_vcard_data(
    first_name: str,
    last_name: str,
    phone: str,
    email: str,
    org: Optional[str] = None,
    title: Optional[str] = None,
    url: Optional[str] = None
) -> str:
    lines = [
        "BEGIN:VCARD",
        "VERSION:3.0",
        f"N:{last_name};{first_name};;;",
        f"FN:{first_name} {last_name}",
        f"TEL;TYPE=CELL,VOICE:{phone}",
        f"EMAIL;TYPE=PREF,INTERNET:{email}"
    ]
    
    if org:
        lines.append(f"ORG:{org}")
    if title:
        lines.append(f"TITLE:{title}")
    if url:
        lines.append(f"URL:{url}")
        
    lines.append("END:VCARD")
    return "\n".join(lines)
