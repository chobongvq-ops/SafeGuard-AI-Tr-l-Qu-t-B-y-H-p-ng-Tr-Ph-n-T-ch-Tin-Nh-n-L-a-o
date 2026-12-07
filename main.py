from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


class SafeGuardAnalyzer:
    """Lớp xử lý logic cốt lõi cho hệ thống SafeGuard AI."""

    SUPPORTED_TYPES = ("contract", "message", "link")
    SEVERITY_ORDER = {"Cao": 3, "Trung bình": 2, "Thấp": 1}
    RISK_SCORES = {"Thấp": 0, "Trung bình": 50, "Cao": 85}

    OFFICIAL_DOMAINS = (
        "vietcombank.com.vn",
        "techcombank.com.vn",
        "mbank.com.vn",
        "bidv.com.vn",
        "agribank.com.vn",
        "acb.com.vn",
        "vpbank.com.vn",
        "tpbank.com.vn",
        "gov.vn",
        "dichvucong.gov.vn",
    )

    SHORTENER_DOMAINS = (
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
    )

    HIGH_KEYWORDS = [
        "chuyển tiền gấp",
        "chuyển tiền liền",
        "chuyển tiền ngay",
        "chuyển khoản ngay",
        "chuyển khoản gấp",
        "chuyển gấp",
        "chuyển liền",
        "cọc 3 tháng",
        "cọc 2 tháng",
        "đặt cọc ngay",
        "đặt cọc gấp",
        "không hoàn lại cọc",
        "không hoàn cọc",
        "mất cọc",
        "mã otp",
        "otp",
        "mật khẩu",
        "khóa tài khoản",
        "tài khoản bị khóa",
        "trúng thưởng",
        "lãi suất cao",
        "lãi suất khủng",
        "lừa đảo",
        "giả mạo",
        "phishing",
        "scam",
        "hack",
        "mất tiền",
        "nguy cơ cao",
        "rủi ro cao",
    ]

    MEDIUM_KEYWORDS = [
        "chuyển khoản",
        "đặt cọc",
        "cọc",
        "khẩn cấp",
        "xác minh",
        "phí",
        "bồi thường",
        "điều khoản",
        "cam kết",
        "thanh toán",
        "đơn phương",
    ]

    def __init__(self) -> None:
        self.contract_rules: List[Dict[str, Any]] = [
            {
                "keyword": "cọc 3 tháng",
                "level": "Cao",
                "warning": "Yêu cầu đặt cọc 3 tháng tiềm ẩn rủi ro tài chính lớn nếu xảy ra tranh chấp.",
                "advice": "Thương lượng mức cọc hợp lý và quy định rõ điều kiện hoàn trả trong hợp đồng.",
            },
            {
                "keyword": "cọc 2 tháng",
                "level": "Cao",
                "warning": "Khoản đặt cọc 2 tháng cần được ràng buộc rõ điều kiện hoàn cọc và chấm dứt hợp đồng.",
                "advice": "Kiểm tra kỹ điều khoản phạt cọc và quyền sở hữu/cho thuê hợp pháp của bên giao dịch.",
            },
            {
                "keyword": "không hoàn",
                "level": "Cao",
                "warning": "Điều khoản không hoàn lại cọc gây bất lợi nghiêm trọng nếu giao dịch không thành.",
                "advice": "Yêu cầu làm rõ các trường hợp bất khả kháng hoặc lỗi từ bên kia thì phải hoàn cọc.",
            },
            {
                "keyword": "bồi thường",
                "level": "Trung bình",
                "warning": "Có điều khoản bồi thường thiệt hại cần rà soát kỹ mức đền bù và căn cứ áp dụng.",
                "advice": "Đối chiếu mức bồi thường có cân xứng với giá trị hợp đồng hay không trước khi ký.",
            },
            {
                "keyword": "điều khoản",
                "level": "Trung bình",
                "warning": "Hợp đồng có các điều khoản ràng buộc cần đọc kỹ toàn văn trước khi xác nhận.",
                "advice": "Rà soát kỹ thời hạn, chi phí phát sinh, trách nhiệm các bên và điều kiện chấm dứt.",
            },
        ]

    @staticmethod
    def _is_url(text: str) -> bool:
        cleaned = (text or "").strip()
        if not cleaned or " " in cleaned:
            return False
        if cleaned.replace(".", "", 1).replace(",", "", 1).isdigit():
            return False
        if re.match(r"^(?:https?://|www\.)[^\s]+$", cleaned, re.IGNORECASE):
            return True
        parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
        return bool(parsed.netloc and "." in parsed.netloc)

    @staticmethod
    def _is_ip_host(host: str) -> bool:
        host_only = host.split(":", 1)[0].strip("[]")
        return bool(re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host_only))

    def _detect_type(
        self, text: str, mode: str, explicit_type: Optional[str] = None
    ) -> str:
        if explicit_type and str(explicit_type).strip():
            return str(explicit_type).strip().lower()
        norm_mode = (mode or "message").strip().lower()
        if norm_mode in ("contract", "hop_dong", "hợp đồng"):
            return "contract"
        if norm_mode in ("link", "url") or self._is_url(text):
            return "link"
        return "message"

    def _analyze_link(
        self, url_text: str
    ) -> Tuple[str, List[Dict[str, str]], List[str]]:
        lowered = url_text.lower()
        parsed = urlparse(url_text if "://" in url_text else f"http://{url_text}")
        host = (parsed.netloc or "").lower().split(":", 1)[0]
        path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

        warnings: List[Dict[str, str]] = []
        recommendations: List[str] = [
            "Luôn kiểm tra kỹ tên miền và chứng chỉ bảo mật trước khi cung cấp thông tin cá nhân.",
            "Không nhập mật khẩu, mã OTP hoặc thông tin ngân hàng qua đường dẫn không rõ nguồn gốc.",
        ]

        if self._is_ip_host(host):
            warnings.append(
                {
                    "code": "LINK_RAW_IP",
                    "level": "Cao",
                    "message": f"Liên kết sử dụng địa chỉ IP trực tiếp ({host}) thay vì tên miền rõ ràng.",
                }
            )
            recommendations.insert(
                0,
                "Không truy cập hoặc tải tệp từ liên kết dùng địa chỉ IP trực tiếp không rõ nguồn gốc.",
            )

        if any(
            tok in path_and_query or lowered.endswith(tok)
            for tok in (".apk", ".exe", ".msi")
        ):
            warnings.append(
                {
                    "code": "LINK_APK_DOWNLOAD",
                    "level": "Cao",
                    "message": "Liên kết dẫn tới tệp cài đặt/ứng dụng (.apk) tiềm ẩn nguy cơ mã độc.",
                }
            )
            recommendations.insert(
                0,
                "Không tải hoặc cài đặt tệp .apk từ liên kết lạ ngoài kho ứng dụng chính thức.",
            )

        if host in self.SHORTENER_DOMAINS or any(
            host.endswith(f".{d}") for d in self.SHORTENER_DOMAINS
        ):
            warnings.append(
                {
                    "code": "LINK_SHORTENED",
                    "level": "Trung bình",
                    "message": f"Liên kết rút gọn ({host}) che giấu địa chỉ đích thực sự.",
                }
            )
            recommendations.insert(
                0,
                "Thận trọng khi mở liên kết rút gọn; kiểm tra nguồn gửi trước khi truy cập.",
            )

        if not warnings:
            if any(host == d or host.endswith(f".{d}") for d in self.OFFICIAL_DOMAINS):
                return "Thấp", [], recommendations
            if any(
                k in lowered
                for k in ("login", "verify", "otp", "free", "gift", "claim")
            ):
                warnings.append(
                    {
                        "code": "LINK_SUSPICIOUS_PATH",
                        "level": "Cao",
                        "message": "Đường dẫn chứa từ khóa nhạy cảm hoặc có dấu hiệu giả mạo.",
                    }
                )
                return "Cao", warnings, recommendations
            return "Thấp", [], recommendations

        level = "Cao" if any(w.get("level") == "Cao" for w in warnings) else "Trung bình"
        return level, warnings, recommendations

    def _analyze_text(
        self, text: str, resp_type: str
    ) -> Tuple[str, List[Dict[str, str]], List[str], List[str]]:
        lowered = text.lower()
        warnings: List[Dict[str, str]] = []
        recommendations: List[str] = []
        matched: List[str] = []

        for rule in self.contract_rules:
            if rule["keyword"] in lowered:
                matched.append(rule["keyword"])
                warnings.append(
                    {
                        "code": "CONTRACT_RULE",
                        "level": rule["level"],
                        "message": rule["warning"],
                    }
                )
                if rule["advice"] not in recommendations:
                    recommendations.append(rule["advice"])

        high_hits = [kw for kw in self.HIGH_KEYWORDS if kw in lowered]
        med_hits = [kw for kw in self.MEDIUM_KEYWORDS if kw in lowered]

        urgent_tokens = ("gấp", "ngay", "liền", "khẩn cấp", "lập tức")
        money_tokens = (
            "tiền",
            "khoản",
            "cọc",
            "phí",
            "tài khoản",
            "vnd",
            "đồng",
            "triệu",
        )
        if (
            not high_hits
            and any(u in lowered for u in urgent_tokens)
            and any(m in lowered for m in money_tokens)
        ):
            high_hits.append("yêu cầu gấp liên quan tiền/tài khoản")

        for kw in high_hits:
            if kw not in matched:
                matched.append(kw)
            warnings.append(
                {
                    "code": "HIGH_RISK_KEYWORD",
                    "level": "Cao",
                    "message": f"Phát hiện dấu hiệu rủi ro cao: '{kw}'.",
                }
            )

        for kw in med_hits:
            if kw not in matched:
                matched.append(kw)
            warnings.append(
                {
                    "code": "MEDIUM_RISK_KEYWORD",
                    "level": "Trung bình",
                    "message": f"Nội dung chứa yếu tố cần lưu ý: '{kw}'.",
                }
            )

        if any(w.get("level") == "Cao" for w in warnings):
            risk_level = "Cao"
            while len(warnings) < 3:
                warnings.append(
                    {
                        "code": "HIGH_RISK_ADVICE",
                        "level": "Cao",
                        "message": "Cảnh báo: cần xác minh kỹ trước khi chuyển tiền, đặt cọc hoặc cung cấp thông tin.",
                    }
                )
            for rec in (
                "Không chuyển tiền, đặt cọc hoặc cung cấp mã OTP/mật khẩu khi chưa xác thực.",
                "Kiểm tra kỹ danh tính người gửi hoặc tính pháp lý qua kênh chính thức.",
                "Lưu lại bằng chứng và trao đổi thêm trước khi ký kết hoặc giao dịch.",
            ):
                if rec not in recommendations:
                    recommendations.append(rec)
        elif warnings or len(text) > 180:
            risk_level = "Trung bình"
            if not warnings:
                warnings.append(
                    {
                        "code": "LONG_CONTENT_REVIEW",
                        "level": "Trung bình",
                        "message": "Nội dung dài hoặc có nhiều điều khoản, cần đọc kỹ trước khi xác nhận.",
                    }
                )
            for rec in (
                "Đọc kỹ các điều khoản, chi phí phát sinh và thời hạn cam kết trước khi đồng ý.",
                "Xác minh lại thông tin qua nguồn đáng tin cậy.",
            ):
                if rec not in recommendations:
                    recommendations.append(rec)
        else:
            risk_level = "Thấp"
            warnings = []
            recommendations = [
                "Nội dung an toàn; vẫn nên giữ thói quen bảo mật thông tin cá nhân và mã OTP.",
                "Kiểm tra kỹ thông tin giao dịch và nguồn gửi trước khi xác nhận.",
            ]

        return risk_level, warnings, recommendations, matched

    def analyze(
        self,
        text: str,
        content_type: str = "message",
        explicit_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        cleaned = (text or "").strip()
        resp_type = self._detect_type(cleaned, content_type, explicit_type=explicit_type)
        db_content_type = "contract" if resp_type == "contract" else "message"

        if resp_type == "link":
            risk_level, warnings, recommendations = self._analyze_link(cleaned)
            matched: List[str] = [w["code"] for w in warnings]
        else:
            risk_level, warnings, recommendations, matched = self._analyze_text(
                cleaned, resp_type
            )

        if risk_level == "Thấp":
            risk_score = 0
            summary = "Nội dung an toàn, chưa phát hiện dấu hiệu rủi ro."
        elif risk_level == "Trung bình":
            risk_score = min(79, 50 + len(warnings) * 5)
            summary = (
                warnings[0]["message"] if warnings else "Nội dung có yếu tố cần lưu ý."
            )
        else:
            risk_score = min(100, 85 + len(warnings) * 3)
            summary = (
                warnings[0]["message"] if warnings else "Phát hiện dấu hiệu rủi ro cao."
            )

        return {
            "success": True,
            "status": "ok",
            "type": resp_type,
            "content_type": db_content_type,
            "input_text": cleaned,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "warning_summary": summary,
            "summary": summary,
            "message": summary,
            "warnings": warnings,
            "warning_count": len(warnings),
            "recommendations": recommendations,
            "matched_keywords": matched,
            "details": {
                "type": resp_type,
                "content_type": db_content_type,
                "risk_level": risk_level,
                "risk_score": risk_score,
                "matched_keywords": matched,
                "warning_count": len(warnings),
            },
            "checked_at": datetime.now().isoformat(timespec="seconds"),
        }


_default_analyzer = SafeGuardAnalyzer()


def analyze_content(
    text: str,
    content_type: str = "message",
    explicit_type: Optional[str] = None,
) -> Dict[str, Any]:
    return _default_analyzer.analyze(
        text=text, content_type=content_type, explicit_type=explicit_type
    )


def analyze_contract_text(text: str) -> Dict[str, Any]:
    return _default_analyzer.analyze(
        text=text, content_type="contract", explicit_type="contract"
    )


def analyze_contract(text: str) -> Dict[str, Any]:
    return analyze_contract_text(text)


def analyze_message_text(text: str) -> Dict[str, Any]:
    return _default_analyzer.analyze(
        text=text, content_type="message", explicit_type="message"
    )


def analyze_message(text: str) -> Dict[str, Any]:
    return analyze_message_text(text)


def analyze_link_text(text: str) -> Dict[str, Any]:
    return _default_analyzer.analyze(
        text=text, content_type="link", explicit_type="link"
    )


def analyze_link_url(text: str) -> Dict[str, Any]:
    return analyze_link_text(text)


def analyze_link(text: str) -> Dict[str, Any]:
    return analyze_link_text(text)


def analyze_url(text: str) -> Dict[str, Any]:
    return analyze_link_text(text)