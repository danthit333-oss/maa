export default function Icon({ name, alt = "", className = "app-icon" }) {
  return <img className={className} src={`${import.meta.env.BASE_URL}icons/${name}.svg`} alt={alt} />;
}
