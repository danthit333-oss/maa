import Icon from "./Icon";
import { outcomeLabel, sensorLabel, severityLabel, vulnerabilityLabel } from "../labels";

export default function EventDrawer({ event, onClose }) {
  if (!event) return null;
  const metadata = event.request_metadata || {};
  return (
    <div className="drawer-backdrop" role="presentation" onMouseDown={onClose}>
      <aside className="event-drawer" role="dialog" aria-modal="true" aria-label="Chi tiết sự kiện" onMouseDown={(e) => e.stopPropagation()}>
        <header><div><span>Thông tin chi tiết</span><h2>{vulnerabilityLabel(event.vulnerability)}</h2></div><button className="icon-button" onClick={onClose} aria-label="Đóng"><Icon name="x" /></button></header>
        <dl className="event-detail-grid">
          <dt>Event ID</dt><dd><code>{event.id}</code></dd>
          <dt>Thời gian</dt><dd>{new Date(event.observed_at).toLocaleString("vi-VN")}</dd>
          <dt>Nguồn truy cập</dt><dd><code>{event.source_ip}</code></dd>
          <dt>Nguồn theo dõi</dt><dd>{sensorLabel(event.sensor_id)}</dd>
          <dt>Hoạt động</dt><dd><code>{event.method} {event.path}</code></dd>
          <dt>Mức độ</dt><dd><span className={`severity severity-${event.severity}`}>{severityLabel(event.severity)}</span></dd>
          <dt>Kết quả</dt><dd>{outcomeLabel(event.outcome)}</dd>
          <dt>Dấu hiệu</dt><dd>{event.signals?.join(", ") || "Chưa có dấu hiệu bổ sung"}</dd>
          {metadata.ml_ready && <><dt>Mô hình AI</dt><dd>{metadata.ml_model || "XGBoost"}</dd></>}
          {metadata.ml_ready && <><dt>Độ tin cậy</dt><dd><strong>{(Number(metadata.ml_confidence || 0) * 100).toFixed(1)}%</strong></dd></>}
          {metadata.packet_count != null && <><dt>Số packet</dt><dd>{Number(metadata.packet_count).toLocaleString("vi-VN")}</dd></>}
          {metadata.protocol && <><dt>Giao thức</dt><dd><code>{metadata.protocol}</code></dd></>}
        </dl>
        <section><h3>Nội dung đã ghi nhận</h3><pre>{event.payload || "Không có nội dung đi kèm"}</pre></section>
        <section><h3>Thông tin kỹ thuật</h3><pre>{JSON.stringify(metadata, null, 2)}</pre></section>
      </aside>
    </div>
  );
}
