import Icon from "./Icon";

export default function StatCard({ icon, label, value, tone = "cyan", detail }) {
  return (
    <article className={`stat-card tone-${tone}`}>
      <div className="stat-icon"><Icon name={icon} alt="" /></div>
      <div>
        <p>{label}</p>
        <strong>{Number(value || 0).toLocaleString("vi-VN")}</strong>
        <small>{detail}</small>
      </div>
    </article>
  );
}
