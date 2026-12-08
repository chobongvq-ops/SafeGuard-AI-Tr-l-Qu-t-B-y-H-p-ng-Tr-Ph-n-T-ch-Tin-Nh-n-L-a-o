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

    SCAM_PHRASES = (
        "bấm vào link",
        "nhấn vào link",
        "truy cập đường dẫn",
        "cung cấp mã otp",
        "nhập mã otp",
        "nhập mật khẩu",
        "xác thực tài khoản ngay",
        "tài khoản sẽ bị khóa",
        "nhận thưởng ngay",
        "trúng giải",
        "vay không cần thế chấp",
        "giải ngân nhanh",
    )

    SAFE_MESSAGE_CUES = (
        "không gửi link",
        "không gửi đường dẫn",
        "không yêu cầu cung cấp",
        "không yêu cầu nhập",
        "không bao giờ hỏi",
        "tại chi nhánh",
        "trực tiếp trên ứng dụng",
        "kênh chính thức",
        "cảm ơn quý khách",
        "chúc quý khách",
    )

    _SAFE_CONTEXT_PHRASES = (
        "không gửi link",
        "không gửi đường dẫn",
        "không yêu cầu",
        "không cung cấp",
        "không chia sẻ",
        "không bao giờ hỏi",
        "cảnh báo lừa đảo",
        "cảnh báo giả mạo",
        "tại chi nhánh",
        "trực tiếp trên ứng dụng",
    )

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

    @staticmethod
    def _has_keyword(lowered: str, kw: str) -> bool:
        if kw == "otp":
            return bool(re.search(r"(?<![a-z0-9_])otp(?![a-z0-9_])", lowered))
        return kw in lowered

    def _is_negated_or_warning_context(self, lowered: str, kw: str) -> bool:
        idx = lowered.find(kw)
        if idx == -1:
            return False
        window_start = max(0, idx - 45)
        window_end = min(len(lowered), idx + len(kw) + 45)
        snippet = lowered[window_start:window_end]
        return any(phrase in snippet for phrase in self._SAFE_CONTEXT_PHRASES)

    @staticmethod
    def _extract_urls(text: str) -> List[str]:
        return re.findall(r"(?:https?://|www\.)[^\s]+", text or "", flags=re.IGNORECASE)

    def _detect_type(
        self, text: str, mode: str, explicit_type: Optional[str] = None
    ) -> str:
        if explicit_type and str(explicit_type).strip():
            norm_exp = str(explicit_type).strip().lower()
            if norm_exp in ("contract", "hop_dong", "hợp đồng"):
                return "contract"
            if norm_exp in ("link", "url"):
                return "link"
            if norm_exp in ("message", "tin_nhan", "tin nhắn"):
                return "message"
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

        if resp_type == "contract":
            for rule in self.contract_rules:
                if self._has_keyword(lowered, rule["keyword"]):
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

        high_hits = [
            kw
            for kw in self.HIGH_KEYWORDS
            if self._has_keyword(lowered, kw)
            and not self._is_negated_or_warning_context(lowered, kw)
        ]
        med_hits = [
            kw
            for kw in self.MEDIUM_KEYWORDS
            if self._has_keyword(lowered, kw)
            and not self._is_negated_or_warning_context(lowered, kw)
        ]

        scam_phrase_hits = [
            phrase for phrase in self.SCAM_PHRASES if phrase in lowered
        ]
        for phrase in scam_phrase_hits:
            if phrase not in matched:
                matched.append(phrase)
            warnings.append(
                {
                    "code": "SCAM_PATTERN",
                    "level": "Cao",
                    "message": f"Phát hiện mẫu câu lừa đảo/thao túng: '{phrase}'.",
                }
            )

        for found_url in self._extract_urls(text):
            link_level, link_warns, _ = self._analyze_link(found_url)
            if link_level != "Thấp":
                for lw in link_warns:
                    if lw["code"] not in matched:
                        matched.append(lw["code"])
                    warnings.append(lw)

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
            and not scam_phrase_hits
            and any(u in lowered for u in urgent_tokens)
            and any(m in lowered for m in money_tokens)
            and not any(p in lowered for p in ("không gửi link", "không yêu cầu"))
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

    def _calculate_risk_assessment(
        self,
        cleaned_text: str,
        resp_type: str,
        detected_level: str,
        warnings: List[Dict[str, str]],
        matched: List[str],
    ) -> Tuple[int, str, List[Dict[str, Any]]]:
        """Tính điểm rủi ro động (0..100), đồng bộ mức độ và bảng phân rã."""
        lowered = cleaned_text.lower()
        breakdown: List[Dict[str, Any]] = []
        signal_points = 0

        if not cleaned_text:
            return 0, "Thấp", breakdown

        if resp_type == "link":
            for w in warnings:
                code = w.get("code", "LINK_WARNING")
                lvl = w.get("level", "Trung bình")
                pts = 25 if lvl == "Cao" else 12
                signal_points += pts
                breakdown.append(
                    {"factor": code, "points": pts, "message": w.get("message", "")}
                )
            if not breakdown and detected_level == "Cao":
                signal_points = 10
                breakdown.append(
                    {
                        "factor": "LINK_HIGH_RISK",
                        "points": 10,
                        "message": "Liên kết có dấu hiệu rủi ro cao.",
                    }
                )
        else:
            contract_high = sum(
                1
                for w in warnings
                if w.get("code") == "CONTRACT_RULE" and w.get("level") == "Cao"
            )
            contract_med = sum(
                1
                for w in warnings
                if w.get("code") == "CONTRACT_RULE" and w.get("level") != "Cao"
            )
            high_kw_count = sum(
                1
                for kw in self.HIGH_KEYWORDS
                if self._has_keyword(lowered, kw)
                and not self._is_negated_or_warning_context(lowered, kw)
            )
            scam_phrase_count = sum(
                1 for phrase in self.SCAM_PHRASES if phrase in lowered
            )
            inferred_urgent_money = (
                1
                if (
                    high_kw_count == 0
                    and scam_phrase_count == 0
                    and "yêu cầu gấp liên quan tiền/tài khoản" in matched
                )
                else 0
            )
            med_kw_count = sum(
                1
                for kw in self.MEDIUM_KEYWORDS
                if self._has_keyword(lowered, kw)
                and not self._is_negated_or_warning_context(lowered, kw)
            )
            long_text_bonus = 1 if len(cleaned_text) > 180 else 0

            if contract_high:
                pts = contract_high * 12
                signal_points += pts
                breakdown.append(
                    {
                        "factor": "contract_high_rules",
                        "count": contract_high,
                        "points": pts,
                    }
                )
            if contract_med:
                pts = contract_med * 6
                signal_points += pts
                breakdown.append(
                    {
                        "factor": "contract_medium_rules",
                        "count": contract_med,
                        "points": pts,
                    }
                )
            total_high = high_kw_count + scam_phrase_count + inferred_urgent_money
            if total_high:
                pts = total_high * 8
                signal_points += pts
                breakdown.append(
                    {
                        "factor": "high_risk_signals",
                        "count": total_high,
                        "points": pts,
                    }
                )
            if med_kw_count:
                pts = med_kw_count * 4
                signal_points += pts
                breakdown.append(
                    {
                        "factor": "medium_risk_keywords",
                        "count": med_kw_count,
                        "points": pts,
                    }
                )
            if long_text_bonus and not breakdown:
                signal_points += 5
                breakdown.append(
                    {
                        "factor": "long_text_review",
                        "count": 1,
                        "points": 5,
                    }
                )

        if detected_level == "Cao":
            risk_score = max(70, min(100, 64 + signal_points))
            final_level = "Cao"
        elif detected_level == "Trung bình":
            risk_score = max(40, min(69, 36 + signal_points))
            final_level = "Trung bình"
        else:
            risk_score = 0
            final_level = "Thấp"

        return risk_score, final_level, breakdown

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
            detected_level, warnings, recommendations = self._analyze_link(cleaned)
            matched: List[str] = [w["code"] for w in warnings]
        else:
            detected_level, warnings, recommendations, matched = self._analyze_text(
                cleaned, resp_type
            )

        risk_score, risk_level, score_breakdown = self._calculate_risk_assessment(
            cleaned_text=cleaned,
            resp_type=resp_type,
            detected_level=detected_level,
            warnings=warnings,
            matched=matched,
        )

        if risk_level == "Thấp":
            summary = "Tin nhắn/nội dung an toàn, chưa phát hiện dấu hiệu lừa đảo hay rủi ro."
        elif risk_level == "Trung bình":
            summary = (
                warnings[0]["message"]
                if warnings
                else "Nội dung có yếu tố cần lưu ý trước khi xác nhận."
            )
        else:
            summary = (
                warnings[0]["message"]
                if warnings
                else "Phát hiện dấu hiệu tin nhắn lừa đảo / rủi ro cao."
            )

        return {
            "success": True,
            "status": "ok",
            "type": resp_type,
            "content_type": db_content_type,
            "input_text": cleaned,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "score_breakdown": score_breakdown,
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
                "score_breakdown": score_breakdown,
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