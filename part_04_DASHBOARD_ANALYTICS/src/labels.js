const vulnerabilityLabels = {
  Benign: "Lưu lượng bình thường",
  BruteForce: "AI: Dò mật khẩu",
  DDoS: "AI: Tấn công DDoS",
  DoS: "AI: Tấn công DoS",
  Mirai: "AI: Mã độc Mirai",
  Recon: "AI: Trinh sát mạng",
  Spoofing: "AI: Giả mạo mạng",
  brute_force: "Dò mật khẩu nhiều lần",
  command_injection: "Chèn lệnh hệ thống",
  idor: "Truy cập hồ sơ không đúng quyền",
  path_traversal: "Dò tìm tệp trái phép",
  reflected_xss: "Chèn mã trên đường dẫn",
  remote_file_inclusion: "Nạp tệp từ xa",
  sql_injection: "Chèn câu lệnh SQL",
  ssh_activity: "Hoạt động SSH",
  ssh_command: "Lệnh trong SSH mồi",
  ssh_file_transfer: "Truyền tệp qua SSH",
  ssh_login_attempt: "Thử đăng nhập SSH",
  stored_xss: "Chèn mã vào nội dung lưu trữ",
  unrestricted_file_upload: "Tải lên tệp không an toàn",
  weak_credentials: "Đăng nhập bằng mật khẩu yếu",
  xxe: "Đọc dữ liệu qua XML",
};

const severityLabels = {
  critical: "Nghiêm trọng",
  high: "Cao",
  medium: "Trung bình",
  low: "Thấp",
  info: "Thông tin",
};

const sensorLabels = {
  "web-honeypot-01": "Web Honeypot",
  "ssh-honeypot-01": "SSH Honeypot",
  "ids-ml-01": "IDS và XGBoost",
  "ids-ml-windows-01": "XGBoost Live trên Windows",
  "suricata-windows-01": "Suricata Windows",
  "siem-correlation-01": "Cảnh báo SIEM",
};

const outcomeLabels = {
  command_executed_in_emulated_shell: "Lệnh đã được ghi nhận trong phiên SSH",
  contained_and_observed: "Đã quan sát và cô lập an toàn",
  file_quarantined_by_cowrie: "Tệp đã được Cowrie cách ly",
  ml_network_alert: "AI đã phát hiện lưu lượng mạng bất thường",
  ml_network_observed: "AI đã phân tích lưu lượng mạng",
  network_ids_observed: "Suricata đã ghi nhận lưu lượng mạng",
  simulated_authentication_bypass: "Sự kiện xác thực đã được ghi nhận",
  ssh_decoy_shell_opened: "Đã mở phiên SSH mồi",
  ssh_login_failed: "Đăng nhập SSH không thành công",
  ssh_session_observed: "Đã ghi nhận phiên SSH",
  unsupported_command_observed: "Đã ghi nhận lệnh không được hỗ trợ",
};

function fallback(value, emptyLabel) {
  if (!value) return emptyLabel;
  return String(value).replaceAll("_", " ");
}

export function vulnerabilityLabel(value) {
  return vulnerabilityLabels[value] || fallback(value, "Chưa phân loại");
}

export function severityLabel(value) {
  return severityLabels[value] || fallback(value, "Thông tin");
}

export function sensorLabel(value) {
  return sensorLabels[value] || fallback(value, "Cảm biến chưa xác định");
}

export function outcomeLabel(value) {
  return outcomeLabels[value] || fallback(value, "Đã ghi nhận");
}

export function eventTypeLabel(value) {
  return {
    alert: "Cảnh báo tương quan",
    attack: "Hoạt động đáng chú ý",
    request: "Yêu cầu thông thường",
    system: "Sự kiện hệ thống",
  }[value] || fallback(value, "Sự kiện");
}

export function friendlyError(error) {
  if (error?.status === 401) return "Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại để tiếp tục.";
  if (error?.status === 403) return "Tài khoản chưa có quyền xem dữ liệu giám sát.";
  if (error?.status >= 500) return "Dịch vụ dữ liệu đang bận. Vui lòng thử lại sau ít phút.";
  return "Chưa thể kết nối tới dịch vụ dữ liệu. Hãy kiểm tra hệ thống rồi thử lại.";
}
