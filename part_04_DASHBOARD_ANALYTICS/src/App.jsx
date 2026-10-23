import { useCallback, useEffect, useMemo, useState } from "react";
import { downloadExport, loadEvents, loadSummary } from "./api";
import { demoEvents, demoSummary } from "./demoData";
import EChart from "./components/EChart";
import EventDrawer from "./components/EventDrawer";
import EventTable from "./components/EventTable";
import Icon from "./components/Icon";
import StatCard from "./components/StatCard";
import { friendlyError, sensorLabel, vulnerabilityLabel } from "./labels";

const colors = ["#32d8f4", "#8b5cf6", "#f59e0b", "#ef476f", "#22c55e", "#64748b"];

export default function App({ auth = null }) {
  const [demoMode] = useState(!auth);
  const [summary, setSummary] = useState(demoSummary);
  const [page, setPage] = useState(demoEvents);
  const [filters, setFilters] = useState({ q: "", vulnerability: "", severity: "", sensor_id: "" });
  const [hours, setHours] = useState(24);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);

  const refresh = useCallback(async () => {
    if (demoMode) {
      const items = demoEvents.items.filter((event) =>
        (!filters.q || `${event.path} ${event.source_ip} ${event.payload}`.toLowerCase().includes(filters.q.toLowerCase()))
        && (!filters.vulnerability || event.vulnerability === filters.vulnerability)
        && (!filters.severity || event.severity === filters.severity)
        && (!filters.sensor_id || event.sensor_id === filters.sensor_id));
      setSummary(demoSummary);
      setPage({ ...demoEvents, items, total: items.length });
      setError(null);
      setLastUpdated(new Date());
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [stats, events] = await Promise.all([
        loadSummary(auth, hours), loadEvents(auth, filters),
      ]);
      setSummary(stats);
      setPage(events);
      setLastUpdated(new Date());
    } catch (requestError) {
      setError(requestError);
    } finally {
      setLoading(false);
    }
  }, [auth, demoMode, filters, hours]);

  useEffect(() => {
    refresh();
    const interval = window.setInterval(refresh, 3000);
    const refreshVisibleTab = () => {
      if (document.visibilityState === "visible") refresh();
    };
    document.addEventListener("visibilitychange", refreshVisibleTab);
    return () => {
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", refreshVisibleTab);
    };
  }, [refresh]);

  const vulnerabilities = summary.by_vulnerability || [];
  const sensors = summary.by_sensor || [];
  const sshEvents = Number(summary.ssh_events || 0);
  const sshLogins = Number(summary.ssh_login_attempts || 0);
  const sshCommands = Number(summary.ssh_commands || 0);
  const networkEvents = Number(summary.network_events || 0);
  const suricataAlerts = Number(summary.suricata_alerts || 0);
  const mlInferences = Number(summary.ml_inferences || 0);
  const mlAlerts = Number(summary.ml_alerts || 0);
  const mlConfidence = Number(summary.ml_average_confidence || 0);
  const mlLabels = summary.by_ml_label || [];
  const networkProtocols = summary.by_network_protocol || [];
  const attackRate = summary.total_events
    ? ((summary.attack_events / summary.total_events) * 100).toFixed(1)
    : "0.0";

  const timelineOption = useMemo(() => ({
    backgroundColor: "transparent",
    animation: true,
    animationDuration: 700,
    animationDurationUpdate: 900,
    animationEasingUpdate: "cubicOut",
    tooltip: { trigger: "axis", textStyle: { fontSize: 14 } },
    grid: { left: 50, right: 20, top: 25, bottom: 42 },
    xAxis: { type: "category", data: summary.timeline.map((item) => item.timestamp.slice(11, 16)), axisLabel: { color: "#a8bacb", fontSize: 13, margin: 12 } },
    yAxis: { type: "value", axisLabel: { color: "#a8bacb", fontSize: 13 }, splitLine: { lineStyle: { color: "rgba(123,157,184,.14)" } } },
    series: [{ id: "activity-timeline", name: "Số sự kiện", type: "line", smooth: true, showSymbol: false, areaStyle: { color: "rgba(50,216,244,.12)" }, lineStyle: { color: colors[0], width: 3 }, data: summary.timeline.map((item) => item.count) }],
  }), [summary]);

  const attackOption = useMemo(() => ({
    animation: true,
    animationDuration: 700,
    animationDurationUpdate: 900,
    animationEasingUpdate: "cubicOut",
    tooltip: { trigger: "item", textStyle: { fontSize: 14 } },
    color: colors,
    series: [{ id: "attack-distribution", type: "pie", radius: ["58%", "78%"], label: { show: false }, universalTransition: true, data: vulnerabilities.map((item) => ({ id: item.name, name: vulnerabilityLabel(item.name), value: item.count })) }],
  }), [vulnerabilities]);

  const mlOption = useMemo(() => ({
    backgroundColor: "transparent",
    animation: true,
    animationDurationUpdate: 900,
    animationEasingUpdate: "cubicOut",
    tooltip: { trigger: "axis", axisPointer: { type: "shadow" }, textStyle: { fontSize: 14 } },
    grid: { left: 112, right: 24, top: 18, bottom: 34 },
    xAxis: { type: "value", axisLabel: { color: "#a8bacb", fontSize: 13 }, splitLine: { lineStyle: { color: "rgba(123,157,184,.14)" } } },
    yAxis: { type: "category", data: mlLabels.slice(0, 7).map((item) => vulnerabilityLabel(item.name)).reverse(), axisLabel: { color: "#c3d0dc", fontSize: 13, width: 100, overflow: "truncate" } },
    series: [{ id: "ml-label-distribution", name: "Luồng đã phân loại", type: "bar", data: mlLabels.slice(0, 7).map((item) => item.count).reverse(), barMaxWidth: 24, itemStyle: { color: "#9b7af5", borderRadius: [0, 5, 5, 0] } }],
  }), [mlLabels]);

  async function exportCsv() {
    try { await downloadExport(auth, filters); } catch (exportError) { setError(exportError); }
  }

  return (
    <div className="soc-shell">
      <aside className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}>
        <div className="brand"><span className="brand-mark"><Icon name="shield-check" alt="Biểu tượng bảo vệ" /></span><div><strong>Trung tâm Honeypot</strong><small>Bảng điều khiển giám sát</small></div></div>
        <nav aria-label="Điều hướng dashboard">
          <a className="active" href="#overview"><Icon name="chart-no-axes-combined" />Tổng quan</a>
          <a href="#ssh"><Icon name="server" />Theo dõi SSH</a>
          <a href="#network-ai"><Icon name="radar" />Mạng và AI</a>
          <a href="#sources"><Icon name="network" />Nguồn truy cập</a>
          <a href="#events"><Icon name="radar" />Hoạt động gần đây</a>
        </nav>
        <div className="sensor-status"><span className="status-dot" /><div><strong>{demoMode ? "Chế độ minh họa" : "Dữ liệu đang kết nối"}</strong><small>{demoMode ? "Bộ dữ liệu trình diễn" : `Người dùng: ${auth?.username}`}</small></div></div>
        {auth && <button className="sidebar-action" onClick={auth.logout}><Icon name="log-out" />Đăng xuất</button>}
      </aside>

      <main className="dashboard-main">
        <header className="topbar">
          <button className="icon-button mobile-menu" onClick={() => setMenuOpen(!menuOpen)} aria-label="Mở điều hướng"><Icon name="menu" /></button>
          <div><span className="eyebrow">Trung tâm giám sát an toàn</span><h1>Giám sát Honeypot</h1></div>
          <div className="topbar-actions"><span className={`connection-pill ${demoMode ? "demo" : "live"}`}><span />{loading ? "ĐANG ĐỒNG BỘ" : demoMode ? "DỮ LIỆU MẪU" : "TỰ ĐỘNG CẬP NHẬT"}</span><small className="auto-refresh-note">Mỗi 3 giây{lastUpdated ? ` · gần nhất ${lastUpdated.toLocaleTimeString("vi-VN")}` : ""}</small></div>
        </header>

        {!auth && <section className="access-panel"><div><span className="panel-icon"><Icon name="lock-keyhole" /></span><h2>Bạn đang xem bản minh họa</h2><p>Đăng nhập qua Keycloak để xem dữ liệu giám sát thực tế của hệ thống.</p></div></section>}
        {error && <div className="error-banner"><Icon name="triangle-alert" /><div><strong>Chưa cập nhật được số liệu</strong><span>{friendlyError(error)}</span></div><button onClick={refresh}>Thử lại</button></div>}

        <section className={`friendly-alert ${summary.attack_events ? "attention" : "clear"}`}>
          <Icon name={summary.attack_events ? "triangle-alert" : "shield-check"} />
          <div><strong>{summary.attack_events ? `Đã ghi nhận ${summary.attack_events.toLocaleString("vi-VN")} hoạt động cần chú ý trong ${hours} giờ qua.` : `Chưa ghi nhận hoạt động bất thường trong ${hours} giờ qua.`}</strong></div>
        </section>

        <section id="overview" className="stat-grid">
          <StatCard icon="activity" label="Tổng hoạt động" value={summary.total_events} detail={`${hours} giờ gần nhất`} />
          <StatCard icon="crosshair" label="Hoạt động cần chú ý" value={summary.attack_events} tone="red" detail={`${attackRate}% tổng dữ liệu`} />
          <StatCard icon="network" label="Nguồn truy cập" value={summary.unique_source_ips} tone="violet" detail="Địa chỉ IP khác nhau" />
          <StatCard icon="server" label="Hoạt động SSH" value={sshEvents} tone="green" detail="Được Cowrie ghi nhận" />
        </section>

        <section id="ssh" className="panel ssh-panel">
          <header><div><span className="eyebrow">Theo dõi dịch vụ SSH mồi</span><h2>Hoạt động Cowrie</h2><p>{sshEvents ? "Đã có dữ liệu SSH trong khoảng thời gian đang chọn" : "Chưa có phiên SSH nào trong khoảng thời gian đang chọn"}</p></div><Icon name="server" /></header>
          <div className="ssh-summary-grid">
            <div><span>Tổng hoạt động SSH</span><strong>{sshEvents.toLocaleString("vi-VN")}</strong><small>Kết nối, đăng nhập và câu lệnh</small></div>
            <div><span>Lượt thử đăng nhập</span><strong>{sshLogins.toLocaleString("vi-VN")}</strong><small>Phiên xác thực được Cowrie ghi nhận</small></div>
            <div><span>Câu lệnh đã ghi nhận</span><strong>{sshCommands.toLocaleString("vi-VN")}</strong><small>Hoạt động lệnh trong phiên SSH</small></div>
          </div>
        </section>

        <section id="network-ai" className="panel network-ai-panel">
          <header><div><span className="eyebrow">Suricata Windows và XGBoost</span><h2>Giám sát lưu lượng mạng bằng AI</h2><p>{summary.network_last_seen ? `Dữ liệu gần nhất ${new Date(summary.network_last_seen).toLocaleString("vi-VN")}` : "Chưa nhận được dữ liệu từ sensor mạng"}</p></div><Icon name="radar" /></header>
          <div className="network-summary-grid">
            <div><span>Luồng mạng đã ghi nhận</span><strong>{networkEvents.toLocaleString("vi-VN")}</strong><small>Suricata và sensor Npcap</small></div>
            <div><span>Cảnh báo Suricata</span><strong>{suricataAlerts.toLocaleString("vi-VN")}</strong><small>Phát hiện dựa trên rule</small></div>
            <div><span>Luồng đã chạy XGBoost</span><strong>{mlInferences.toLocaleString("vi-VN")}</strong><small>Đủ hợp đồng 46 đặc trưng</small></div>
            <div><span>Cảnh báo từ AI</span><strong>{mlAlerts.toLocaleString("vi-VN")}</strong><small>Confidence trung bình {(mlConfidence * 100).toFixed(1)}%</small></div>
          </div>
          <div className="network-ai-content">
            <div className="network-chart"><EChart option={mlOption} label="Biểu đồ kết quả phân loại XGBoost" /></div>
            <div className="protocol-summary"><span className="eyebrow">Giao thức quan sát được</span><h3>Phân bố lưu lượng mạng</h3>{networkProtocols.length ? networkProtocols.slice(0, 6).map((item, index) => <div key={item.name}><span className="rank">{String(index + 1).padStart(2, "0")}</span><strong>{item.name}</strong><em>{item.count.toLocaleString("vi-VN")}</em></div>) : <p>Chưa có dữ liệu giao thức.</p>}</div>
          </div>
        </section>

        <section className="charts-grid">
          <article className="panel timeline-panel"><header><div><span className="eyebrow">Diễn biến theo thời gian</span><h2>Cường độ hoạt động</h2></div><select aria-label="Khoảng thời gian" value={hours} onChange={(event) => setHours(Number(event.target.value))}><option value="6">6 giờ</option><option value="24">24 giờ</option><option value="168">7 ngày</option></select></header><div className="chart-box"><EChart option={timelineOption} label="Biểu đồ cường độ hoạt động" /></div></article>
          <article className="panel attack-panel"><header><div><span className="eyebrow">Nhóm hành vi quan sát được</span><h2>Phân bố hoạt động đáng chú ý</h2></div></header><div className="doughnut-layout"><div className="doughnut-box"><EChart option={attackOption} label="Biểu đồ phân bố hoạt động" /></div><div className="legend-list">{vulnerabilities.slice(0, 6).map((item, index) => <div key={item.name}><span style={{ background: colors[index % colors.length] }} /><strong>{vulnerabilityLabel(item.name)}</strong><em>{item.count}</em></div>)}</div></div></article>
        </section>

        <section id="sources" className="intel-grid">
          <article className="panel"><header><div><span className="eyebrow">Nguồn truy cập nổi bật</span><h2>Địa chỉ IP được ghi nhận nhiều</h2></div><Icon name="map-pin" /></header><div className="rank-list">{summary.top_sources.map((item, index) => <div key={item.name}><span className="rank">{String(index + 1).padStart(2, "0")}</span><code>{item.name}</code><strong>{item.count}</strong></div>)}</div></article>
          <article className="panel"><header><div><span className="eyebrow">Khu vực được quan tâm</span><h2>Đường dẫn được truy cập nhiều</h2></div><Icon name="server" /></header><div className="rank-list">{summary.top_paths.map((item, index) => <div key={item.name}><span className="rank">{String(index + 1).padStart(2, "0")}</span><code>{item.name}</code><strong>{item.count}</strong></div>)}</div></article>
        </section>

        <section id="events" className="panel events-panel">
          <header><div><span className="eyebrow">Danh sách theo dõi</span><h2>Hoạt động gần đây</h2><p>{page.total.toLocaleString("vi-VN")} bản ghi phù hợp</p></div>{auth?.canExport && <button className="export-button" type="button" onClick={exportCsv}><Icon name="file-down" />Tải báo cáo CSV</button>}</header>
          <div className="filter-bar">
            <label className="search-field"><Icon name="search" /><input aria-label="Tìm kiếm" value={filters.q} onChange={(event) => setFilters({ ...filters, q: event.target.value })} placeholder="Tìm theo IP, đường dẫn hoặc nội dung" /></label>
            <select aria-label="Phân loại" value={filters.vulnerability} onChange={(event) => setFilters({ ...filters, vulnerability: event.target.value })}><option value="">Mọi loại hoạt động</option>{vulnerabilities.map((item) => <option key={item.name} value={item.name}>{vulnerabilityLabel(item.name)}</option>)}</select>
            <select aria-label="Mức độ" value={filters.severity} onChange={(event) => setFilters({ ...filters, severity: event.target.value })}><option value="">Mọi mức độ</option><option value="critical">Nghiêm trọng</option><option value="high">Cao</option><option value="medium">Trung bình</option><option value="low">Thấp</option><option value="info">Thông tin</option></select>
            <select aria-label="Nguồn theo dõi" value={filters.sensor_id} onChange={(event) => setFilters({ ...filters, sensor_id: event.target.value })}><option value="">Mọi nguồn theo dõi</option>{sensors.map((item) => <option key={item.name} value={item.name}>{sensorLabel(item.name)}</option>)}</select>
          </div>
          <EventTable events={page.items} onSelect={setSelected} />
        </section>
      </main>
      <EventDrawer event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
