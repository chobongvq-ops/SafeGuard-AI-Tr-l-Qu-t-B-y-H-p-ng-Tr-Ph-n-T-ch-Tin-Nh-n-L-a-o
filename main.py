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
    MAX_INPUT_LENGTH = 50_000
    LONG_TEXT_REVIEW_THRESHOLD = 450

    OFFICIAL_DOMAINS = (
        "vietcombank.com.vn",
        "techcombank.com.vn",
        "mbank.com.vn",
        "mbbank.com.vn",
        "bidv.com.vn",
        "agribank.com.vn",
        "acb.com.vn",
        "vpbank.com.vn",
        "tpbank.com.vn",
        "sacombank.com.vn",
        "gov.vn",
        "dichvucong.gov.vn",
    )

    IMPERSONATED_BRANDS = (
        "vietcombank",
        "techcombank",
        "mbbank",
        "mbank",
        "bidv",
        "agribank",
        "acb",
        "vpbank",
        "tpbank",
        "vneid",
        "dichvucong",
        "bocongan",
        "congan",
        "momo",
        "zalopay",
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
        "cọc giữ chỗ",
        "đặt cọc trước khi xem",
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
        "xác thực",
        "phí",
        "bồi thường",
        "điều khoản",
        "cam kết",
        "đơn phương",
    ]

    SCAM_PHRASES = (
        "bấm vào link",
        "nhấn vào link",
        "truy cập đường dẫn",
        "cung cấp mã otp",
        "nhập mã otp",
        "gửi mã otp",
        "nhập mật khẩu",
        "xác thực tài khoản ngay",
        "tài khoản sẽ bị khóa",
        "nhận thưởng ngay",
        "trúng giải",
        "vay không cần thế chấp",
        "giải ngân nhanh",
    )

    _SAFE_CONTEXT_PHRASES = (
        "không gửi link",
        "không gửi đường dẫn",
        "không yêu cầu",
        "không cung cấp",
        "không chia sẻ",
        "không bao giờ hỏi",
        "không bao giờ yêu cầu",
        "cảnh báo lừa đảo",
        "cảnh báo giả mạo",
        "tại chi nhánh",
        "trực tiếp trên ứng dụng",
        "giá thuê",
        "thanh toán đầu tháng",
        "miễn phí dịch vụ",
        "phí quản lý minh bạch",
    )

    _DANGEROUS_EXTS = (".apk", ".exe", ".msi", ".bat", ".scr")

    def __init__(self) -> None:
        self.contract_rules: List[Dict[str, Any]] = [
            {
                "keyword": "cọc 3 tháng",
                "level": "Cao",
                "title": "Đặt cọc dài hạn (3 tháng)",
                "warning": "Yêu cầu đặt cọc 3 tháng tiềm ẩn rủi ro tài chính lớn nếu xảy ra tranh chấp.",
                "advice": "Thương lượng mức cọc hợp lý và quy định rõ điều kiện hoàn trả trong hợp đồng.",
            },
            {
                "keyword": "cọc 2 tháng",
                "level": "Cao",
                "title": "Đặt cọc cao (2 tháng)",
                "warning": "Khoản đặt cọc 2 tháng cần được ràng buộc rõ điều kiện hoàn cọc và chấm dứt hợp đồng.",
                "advice": "Kiểm tra kỹ điều khoản phạt cọc và quyền sở hữu/cho thuê hợp pháp của bên giao dịch.",
            },
            {
                "keyword": "cọc giữ chỗ",
                "level": "Cao",
                "title": "Yêu cầu cọc giữ chỗ trước khi xem phòng",
                "warning": "Yêu cầu chuyển tiền cọc giữ chỗ trước khi xem phòng trực tiếp là dấu hiệu lừa đảo phổ biến.",
                "advice": "Không chuyển tiền giữ chỗ khi chưa xem phòng trực tiếp và kiểm tra giấy tờ chủ nhà.",
            },
            {
                "keyword": "không hoàn",
                "level": "Cao",
                "title": "Điều khoản không hoàn lại cọc",
                "warning": "Điều khoản không hoàn lại cọc gây bất lợi nghiêm trọng nếu giao dịch không thành.",
                "advice": "Yêu cầu làm rõ các trường hợp bất khả kháng hoặc lỗi từ bên kia thì phải hoàn cọc.",
            },
            {
                "keyword": "bồi thường",
                "level": "Trung bình",
                "title": "Điều khoản bồi thường thiệt hại",
                "warning": "Có điều khoản bồi thường thiệt hại cần rà soát kỹ mức đền bù và căn cứ áp dụng.",
                "advice": "Đối chiếu mức bồi thường có cân xứng với giá trị hợp đồng hay không trước khi ký.",
            },
            {
                "keyword": "điều khoản",
                "level": "Trung bình",
                "title": "Rà soát điều khoản ràng buộc",
                "warning": "Hợp đồng có các điều khoản ràng buộc cần đọc kỹ toàn văn trước khi xác nhận.",
                "advice": "Rà soát kỹ thời hạn, chi phí phát sinh, trách nhiệm các bên và điều kiện chấm dứt.",
            },
        ]

    @classmethod
    def _normalize_input(cls, text: Any) -> Tuple[str, bool]:
        if text is None:
            return "", False
        if not isinstance(text, str):
            text = str(text)
        sanitized = re.sub(
            r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\ufeff]", "", text
        )
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in sanitized.splitlines()]
        cleaned = "\n".join(lines).strip()
        if len(cleaned) > cls.MAX_INPUT_LENGTH:
            return cleaned[: cls.MAX_INPUT_LENGTH].strip(), True
        return cleaned, False

    @staticmethod
    def _clean_url_token(url_text: str) -> str:
        return (url_text or "").strip().strip(".,;:!?\"'()[]{}<>")

    @staticmethod
    def _is_ip_host(host: str) -> bool:
        parts = (host or "").split(":", 1)[0].strip("[]").split(".")
        return len(parts) == 4 and all(
            p.isascii() and p.isdigit() and len(p) <= 3 and int(p) <= 255 for p in parts
        )

    @classmethod
    def _is_url(cls, text: str) -> bool:
        cleaned = cls._clean_url_token(text)
        if not cleaned or any(ch.isspace() for ch in cleaned):
            return False
        if cleaned.replace(".", "").replace(",", "").isdigit():
            return False
        if re.match(r"^(?:https?://|www\.)[^\s]+$", cleaned, re.IGNORECASE):
            return True
        try:
            parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
        except ValueError:
            return False
        host = (parsed.netloc or "").split("@")[-1].split(":", 1)[0].lower()
        if not host or "." not in host:
            return False
        return cls._is_ip_host(host) or bool(
            re.match(r"^[a-z]{2,24}$", host.rsplit(".", 1)[-1])
        )

    @staticmethod
    def _has_keyword(lowered: str, kw: str) -> bool:
        if kw == "otp":
            return bool(re.search(r"(?<![a-z0-9_])otp(?![a-z0-9_])", lowered))
        return kw in lowered

    def _is_negated_or_warning_context(self, lowered: str, kw: str) -> bool:
        pos = 0
        found = False
        while (idx := lowered.find(kw, pos)) != -1:
            found = True
            snippet = lowered[max(0, idx - 55) : min(len(lowered), idx + len(kw) + 55)]
            if not any(p in snippet for p in self._SAFE_CONTEXT_PHRASES):
                return False
            pos = idx + len(kw)
        return found

    @classmethod
    def _extract_urls(cls, text: str) -> List[str]:
        seen: List[str] = []
        for item in re.findall(
            r"(?:https?://|www\.)[^\s]+", text or "", flags=re.IGNORECASE
        ):
            cleaned = cls._clean_url_token(item)
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
        return seen

    def _detect_type(
        self, text: str, mode: str, explicit_type: Optional[str] = None
    ) -> str:
        for val in (explicit_type, mode):
            if val and str(val).strip():
                norm = str(val).strip().lower()
                if norm in ("contract", "hop_dong", "hợp đồng", "hop dong"):
                    return "contract"
                if norm in ("link", "url"):
                    return "link"
                if (
                    norm in ("message", "tin_nhan", "tin nhắn", "tin nhan")
                    and val is explicit_type
                ):
                    return "message"
        return "link" if self._is_url(text) else "message"

    @staticmethod
    def _make_warning(
        code: str, level: str, message: str, title: str = "", matched: str = ""
    ) -> Dict[str, str]:
        return {
            "code": code,
            "level": level,
            "severity": level,
            "title": title or message,
            "message": message,
            "detail": message,
            "matched_text": matched,
        }

    def _analyze_link(
        self, url_text: str
    ) -> Tuple[str, List[Dict[str, str]], List[str]]:
        cleaned = self._clean_url_token(url_text)
        lowered = cleaned.lower()
        try:
            parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
            netloc = (parsed.netloc or "").lower()
            host = parsed.hostname or ""
            path_q = f"{parsed.path or ''}?{parsed.query or ''}".lower()
        except ValueError:
            # A broken URL still deserves a visible warning, even inside a message.
            host = ""

        warnings: List[Dict[str, str]] = []
        recs: List[str] = [
            "Luôn kiểm tra kỹ tên miền và chứng chỉ bảo mật trước khi cung cấp thông tin cá nhân.",
            "Không nhập mật khẩu, mã OTP hoặc thông tin ngân hàng qua đường dẫn không rõ nguồn gốc.",
        ]
        if not host or "." not in host or any(ch.isspace() for ch in cleaned):
            warnings.append(
                self._make_warning(
                    "LINK_INVALID_FORMAT",
                    "Trung bình",
                    "Định dạng đường dẫn không đầy đủ.",
                    matched=cleaned,
                )
            )
            return "Trung bình", warnings, recs

        is_official = any(
            host == d or host.endswith(f".{d}") for d in self.OFFICIAL_DOMAINS
        )
        if "@" in netloc:
            warnings.append(
                self._make_warning(
                    "LINK_USERINFO_TRICK",
                    "Cao",
                    f"Liên kết chứa '@' che giấu tên miền thực ({host}).",
                    matched=cleaned,
                )
            )
        if self._is_ip_host(host):
            warnings.append(
                self._make_warning(
                    "LINK_RAW_IP",
                    "Cao",
                    f"Liên kết sử dụng địa chỉ IP trực tiếp ({host}) thay vì tên miền rõ ràng.",
                    matched=host,
                )
            )
            recs.insert(
                0,
                "Không truy cập hoặc tải tệp từ liên kết dùng địa chỉ IP trực tiếp không rõ nguồn gốc.",
            )
        if "xn--" in host:
            warnings.append(
                self._make_warning(
                    "LINK_PUNYCODE_HOMOGRAPH",
                    "Cao",
                    f"Tên miền chứa mã Punycode ({host}), nghi mạo danh website chính thức.",
                    matched=host,
                )
            )
        if any(tok in path_q or lowered.endswith(tok) for tok in self._DANGEROUS_EXTS):
            warnings.append(
                self._make_warning(
                    "LINK_APK_DOWNLOAD",
                    "Cao",
                    "Liên kết dẫn tới tệp cài đặt/ứng dụng (.apk) tiềm ẩn nguy cơ mã độc.",
                    matched=cleaned,
                )
            )
            recs.insert(
                0,
                "Không tải hoặc cài đặt tệp .apk từ liên kết lạ ngoài kho ứng dụng chính thức.",
            )
        if not is_official and any(b in host for b in self.IMPERSONATED_BRANDS):
            warnings.append(
                self._make_warning(
                    "LINK_BRAND_IMPERSONATION",
                    "Cao",
                    f"Tên miền ({host}) nghi mạo danh thương hiệu/cơ quan.",
                    matched=host,
                )
            )
        if host in self.SHORTENER_DOMAINS or any(
            host.endswith(f".{d}") for d in self.SHORTENER_DOMAINS
        ):
            warnings.append(
                self._make_warning(
                    "LINK_SHORTENED",
                    "Trung bình",
                    f"Liên kết rút gọn ({host}) che giấu địa chỉ đích thực sự.",
                    matched=host,
                )
            )
            recs.insert(
                0,
                "Thận trọng khi mở liên kết rút gọn; kiểm tra nguồn gửi trước khi truy cập.",
            )

        if not warnings:
            if not is_official and any(
                k in lowered
                for k in ("login", "verify", "otp", "free", "gift", "claim", "xacminh")
            ):
                warnings.append(
                    self._make_warning(
                        "LINK_SUSPICIOUS_PATH",
                        "Cao",
                        "Đường dẫn chứa từ khóa nhạy cảm hoặc có dấu hiệu giả mạo.",
                        matched=cleaned,
                    )
                )
                return "Cao", warnings, recs
            return "Thấp", [], recs

        level = "Cao" if any(w["level"] == "Cao" for w in warnings) else "Trung bình"
        return level, warnings, list(dict.fromkeys(recs))

    def _analyze_text(
        self, text: str, resp_type: str
    ) -> Tuple[str, List[Dict[str, str]], List[str], List[str]]:
        lowered = text.lower()
        warnings: List[Dict[str, str]] = []
        recs: List[str] = []
        matched: List[str] = []

        if resp_type == "contract":
            for rule in self.contract_rules:
                if self._has_keyword(lowered, rule["keyword"]) and not (
                    rule["level"] == "Trung bình"
                    and self._is_negated_or_warning_context(lowered, rule["keyword"])
                ):
                    matched.append(rule["keyword"])
                    warnings.append(
                        self._make_warning(
                            "CONTRACT_RULE",
                            rule["level"],
                            rule["warning"],
                            rule["title"],
                            rule["keyword"],
                        )
                    )
                    if rule["advice"] not in recs:
                        recs.append(rule["advice"])

        high_hits = [
            k
            for k in self.HIGH_KEYWORDS
            if self._has_keyword(lowered, k)
            and not self._is_negated_or_warning_context(lowered, k)
        ]
        med_hits = [
            k
            for k in self.MEDIUM_KEYWORDS
            if self._has_keyword(lowered, k)
            and not self._is_negated_or_warning_context(lowered, k)
        ]
        scam_hits = [
            p
            for p in self.SCAM_PHRASES
            if p in lowered and not self._is_negated_or_warning_context(lowered, p)
        ]

        covered_high_texts = " ".join(high_hits + list(scam_hits))
        if resp_type == "contract":
            covered_high_texts += " " + " ".join(
                r["keyword"]
                for r in self.contract_rules
                if r["level"] == "Cao" and self._has_keyword(lowered, r["keyword"])
            )
        med_hits = [m for m in med_hits if m not in covered_high_texts]

        for p in scam_hits:
            matched.append(p)
            warnings.append(
                self._make_warning(
                    "SCAM_PATTERN",
                    "Cao",
                    f"Phát hiện mẫu câu lừa đảo/thao túng: '{p}'.",
                    matched=p,
                )
            )

        for url in self._extract_urls(text):
            l_lvl, l_warns, l_recs = self._analyze_link(url)
            if l_lvl != "Thấp":
                for lw in l_warns:
                    if lw["code"] not in matched:
                        matched.append(lw["code"])
                    warnings.append(lw)
                for lr in l_recs:
                    if lr not in recs:
                        recs.append(lr)

        if (
            not high_hits
            and not scam_hits
            and any(u in lowered for u in ("gấp", "ngay", "liền", "khẩn cấp", "lập tức"))
            and any(
                m in lowered
                for m in (
                    "tiền",
                    "khoản",
                    "cọc",
                    "phí",
                    "tài khoản",
                    "vnd",
                    "đồng",
                    "triệu",
                )
            )
            and not any(p in lowered for p in self._SAFE_CONTEXT_PHRASES)
        ):
            high_hits.append("yêu cầu gấp liên quan tiền/tài khoản")

        for k in high_hits:
            if k not in matched:
                matched.append(k)
            warnings.append(
                self._make_warning(
                    "HIGH_RISK_KEYWORD",
                    "Cao",
                    f"Phát hiện dấu hiệu rủi ro cao: '{k}'.",
                    matched=k,
                )
            )
        for k in med_hits:
            if k not in matched:
                matched.append(k)
            warnings.append(
                self._make_warning(
                    "MEDIUM_RISK_KEYWORD",
                    "Trung bình",
                    f"Nội dung chứa yếu tố cần lưu ý: '{k}'.",
                    matched=k,
                )
            )

        if any(w["level"] == "Cao" for w in warnings):
            level = "Cao"
            for r in (
                "Không chuyển tiền, đặt cọc hoặc cung cấp mã OTP/mật khẩu khi chưa xác thực.",
                "Kiểm tra kỹ danh tính người gửi hoặc tính pháp lý qua kênh chính thức.",
                "Lưu lại bằng chứng và trao đổi thêm trước khi ký kết hoặc giao dịch.",
            ):
                if r not in recs:
                    recs.append(r)
        elif warnings or len(text) > self.LONG_TEXT_REVIEW_THRESHOLD:
            level = "Trung bình"
            if not warnings:
                warnings.append(
                    self._make_warning(
                        "LONG_CONTENT_REVIEW",
                        "Trung bình",
                        "Nội dung dài hoặc có nhiều điều khoản, cần đọc kỹ trước khi xác nhận.",
                    )
                )
            for r in (
                "Đọc kỹ các điều khoản, chi phí phát sinh và thời hạn cam kết trước khi đồng ý.",
                "Xác minh lại thông tin qua nguồn đáng tin cậy.",
            ):
                if r not in recs:
                    recs.append(r)
        else:
            level = "Thấp"
            warnings = []
            recs = [
                "Luôn bảo mật thông tin cá nhân và mã OTP.",
                "Kiểm tra kỹ thông tin giao dịch và nguồn gửi trước khi xác nhận.",
            ]
        return level, warnings, recs, list(dict.fromkeys(matched))

    def _calculate_risk_assessment(
        self,
        cleaned: str,
        resp_type: str,
        detected_level: str,
        warnings: List[Dict[str, str]],
    ) -> Tuple[int, str, List[Dict[str, Any]]]:
        if not cleaned:
            return 0, "Thấp", []

        dedup_warnings: List[Dict[str, str]] = []
        seen_keys = set()
        for w in warnings:
            key = (w.get("code", ""), w.get("matched_text", ""))
            if key not in seen_keys:
                seen_keys.add(key)
                dedup_warnings.append(w)

        breakdown: List[Dict[str, Any]] = []
        pts = 0
        for w in dedup_warnings:
            w_pts = 15 if w["level"] == "Cao" else 8
            pts += w_pts
            breakdown.append(
                {"factor": w["code"], "points": w_pts, "message": w["message"]}
            )

        if detected_level == "Cao":
            return max(70, min(100, 65 + pts)), "Cao", breakdown
        if detected_level == "Trung bình":
            return max(40, min(69, 36 + pts)), "Trung bình", breakdown
        return 0, "Thấp", []

    def analyze(
        self,
        text: str,
        content_type: str = "message",
        explicit_type: Optional[str] = None,
    ) -> Dict[str, Any]:
        cleaned, is_truncated = self._normalize_input(text)
        resp_type = self._detect_type(cleaned, content_type, explicit_type=explicit_type)
        checked_at = datetime.now().isoformat(timespec="seconds")

        if not cleaned:
            msg = "Vui lòng nhập nội dung cần kiểm tra."
            return {
                "success": False,
                "status": "error",
                "type": resp_type,
                "content_type": resp_type,
                "input_text": "",
                "is_truncated": False,
                "risk_level": "Thấp",
                "risk_score": 0,
                "score_breakdown": [],
                "warning_summary": msg,
                "summary": msg,
                "message": msg,
                "warnings": [],
                "warning_count": 0,
                "recommendations": [
                    "Nhập nội dung hợp đồng, tin nhắn hoặc đường dẫn cần kiểm tra."
                ],
                "matched_keywords": [],
                "details": {
                    "type": resp_type,
                    "content_type": resp_type,
                    "risk_level": "Thấp",
                    "risk_score": 0,
                    "score_breakdown": [],
                    "matched_keywords": [],
                    "warning_count": 0,
                },
                "checked_at": checked_at,
            }

        if resp_type == "link":
            det_level, warnings, recs = self._analyze_link(cleaned)
            matched = [w["code"] for w in warnings]
        else:
            det_level, warnings, recs, matched = self._analyze_text(cleaned, resp_type)

        if is_truncated:
            warnings.append(
                self._make_warning(
                    "INPUT_TRUNCATED",
                    "Trung bình",
                    f"Nội dung vượt quá {self.MAX_INPUT_LENGTH} ký tự nên chỉ phân tích phần đầu.",
                )
            )
            if det_level == "Thấp":
                det_level = "Trung bình"

        score, level, breakdown = self._calculate_risk_assessment(
            cleaned, resp_type, det_level, warnings
        )
        summary = (
            "Chưa phát hiện dấu hiệu rủi ro trong nội dung đã kiểm tra."
            if level == "Thấp"
            else (
                warnings[0]["message"]
                if warnings
                else "Nội dung có yếu tố cần lưu ý."
            )
        )

        return {
            "success": True,
            "status": "ok",
            "type": resp_type,
            "content_type": resp_type,
            "input_text": cleaned,
            "is_truncated": is_truncated,
            "risk_level": level,
            "risk_score": score,
            "score_breakdown": breakdown,
            "warning_summary": summary,
            "summary": summary,
            "message": summary,
            "warnings": warnings,
            "warning_count": len(warnings),
            "recommendations": recs,
            "matched_keywords": matched,
            "details": {
                "type": resp_type,
                "content_type": resp_type,
                "risk_level": level,
                "risk_score": score,
                "score_breakdown": breakdown,
                "matched_keywords": matched,
                "warning_count": len(warnings),
            },
            "checked_at": checked_at,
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
