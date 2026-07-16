from typing import Dict, Any

def analyze_phone_number(phone_str: str, default_region: str = "US") -> Dict[str, Any]:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    
    try:
        parsed = phonenumbers.parse(phone_str, default_region)
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        
        num_type_code = phonenumbers.number_type(parsed)
        type_mapping = {
            phonenumbers.PhoneNumberType.FIXED_LINE: "Fixed Line",
            phonenumbers.PhoneNumberType.MOBILE: "Mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Toll Free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            phonenumbers.PhoneNumberType.SHARED_COST: "Shared Cost",
            phonenumbers.PhoneNumberType.VOIP: "VOIP",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
            phonenumbers.PhoneNumberType.PAGER: "Pager",
            phonenumbers.PhoneNumberType.UAN: "Universal Access Number",
            phonenumbers.PhoneNumberType.VOICEMAIL: "Voicemail",
            phonenumbers.PhoneNumberType.UNKNOWN: "Unknown"
        }
        number_type = type_mapping.get(num_type_code, "Unknown")
        
        carrier_name = carrier.name_for_number(parsed, "en")
        region_desc = geocoder.description_for_number(parsed, "en")
        timezones = list(timezone.time_zones_for_number(parsed))
        
        country_code = str(parsed.country_code)
        
        international_format = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        national_format = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        e164_format = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        
        return {
            "success": True,
            "raw_input": phone_str,
            "is_valid": is_valid,
            "is_possible": is_possible,
            "international_format": international_format,
            "national_format": national_format,
            "e164_format": e164_format,
            "country_code": country_code,
            "region": region_desc or "Unknown",
            "timezones": timezones,
            "carrier": carrier_name or "Unknown",
            "number_type": number_type
        }
        
    except phonenumbers.phonenumberutil.NumberParseException as e:
        return {
            "success": False,
            "raw_input": phone_str,
            "error": str(e),
            "is_valid": False,
            "is_possible": False
        }
