import { eventTypeLabel, sensorLabel, severityLabel, vulnerabilityLabel } from "../labels";

function formatTime(value) {
  return new Intl.DateTimeFormat("vi-VN", {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(new Date(value));
}

export default function EventTable({ events, onSelect }) {
  return (
    <div className="event-table-wrap overflow-x-auto">
      <table className="event-table w-full align-middle">
        <colgroup>
          <col className="col-time" />
          <col className="col-severity" />
          <col className="col-category" />
          <col className="col-source" />
          <col className="col-activity" />
          <col className="col-sensor" />
        </colgroup>
        <thead>
          <tr><th>Thời gian</th><th>Mức độ</th><th>Phân loại</th><th>Nguồn truy cập</th><th>Hoạt động ghi nhận</th><th>Nguồn theo dõi</th></tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr
              key={event.id}
              tabIndex="0"
              onClick={() => onSelect(event)}
              onKeyDown={(keyEvent) => {
                if (keyEvent.key === "Enter" || keyEvent.key === " ") onSelect(event);
              }}
              aria-label={`Mở chi tiết ${vulnerabilityLabel(event.vulnerability)}`}
            >
              <td className="time-cell">{formatTime(event.observed_at)}</td>
              <td><span className={`severity severity-${event.severity}`}>{severityLabel(event.severity)}</span></td>
              <td><strong>{event.vulnerability ? vulnerabilityLabel(event.vulnerability) : eventTypeLabel(event.event_type)}</strong></td>
              <td><code>{event.source_ip}</code></td>
              <td><div className="request-cell"><span className="method">{event.method}</span><code title={event.path}>{event.path}</code></div></td>
              <td><span className="sensor-name">{sensorLabel(event.sensor_id)}</span></td>
            </tr>
          ))}
          {!events.length && <tr><td colSpan="6" className="empty-cell">Chưa có hoạt động phù hợp với bộ lọc hiện tại.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}
