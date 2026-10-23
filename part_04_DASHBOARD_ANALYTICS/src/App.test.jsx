import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import App from "./App";

vi.mock("./components/EChart", () => ({ default: ({ label }) => <div role="img" aria-label={label} /> }));

test("renders the analyst dashboard with downloaded SVG icons", () => {
  render(<App />);
  expect(screen.getByRole("heading", { name: "Giám sát Honeypot" })).toBeInTheDocument();
  expect(screen.getByText("DỮ LIỆU MẪU")).toBeInTheDocument();
  expect(screen.getByText(/Mỗi 3 giây/)).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Hoạt động Cowrie" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Giám sát lưu lượng mạng bằng AI" })).toBeInTheDocument();
  expect(screen.getByRole("img", { name: "Biểu đồ kết quả phân loại XGBoost" })).toBeInTheDocument();
  expect(screen.getByText("Hoạt động cần chú ý")).toBeInTheDocument();
  expect(document.querySelector('img[src$="/icons/shield-check.svg"]')).toBeInTheDocument();
});

test("filters demo events and opens event detail", () => {
  render(<App />);
  fireEvent.change(screen.getByLabelText("Phân loại"), { target: { value: "sql_injection" } });
  const eventRows = screen.getAllByRole("row", { name: /Mở chi tiết/ });
  fireEvent.click(eventRows[0]);
  expect(screen.getByRole("dialog", { name: "Chi tiết sự kiện" })).toBeInTheDocument();
  expect(screen.getByText("Nội dung đã ghi nhận")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Chèn câu lệnh SQL" })).toBeInTheDocument();
});
