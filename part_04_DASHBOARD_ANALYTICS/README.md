# Part 04 — Dashboard Analytics

Dashboard React + Tailwind CSS + Apache ECharts dành cho analyst, lấy dữ liệu từ Part 3 và hiển thị tổng quan, timeline, phân bố tấn công, top IP, top endpoint và bảng event chi tiết.

Thiết kế tham khảo cách T-Pot gom dữ liệu nhiều sensor vào dashboard tập trung, cách Cowrie xuất audit JSON và cách OpenCanary ưu tiên cảnh báo rõ ràng. Giao diện là thiết kế riêng, không sao chép thương hiệu hay màn hình của các dự án đó.

## Icon

Toàn bộ biểu tượng là file SVG Lucide lưu trong `public/icons/`, không dùng emoji, ký tự Unicode giả icon hoặc icon CDN. Lucide phát hành theo giấy phép ISC; bản giấy phép nằm ở `public/icons/LICENSE.txt`.

## Chạy

```powershell
cd part_04_DASHBOARD_ANALYTICS
npm install
npm run dev
```

Mở `http://127.0.0.1:5174`. Khi chưa cấu hình Keycloak, dashboard chỉ dùng bộ dữ liệu minh họa. Trong Compose, dashboard dùng Keycloak Authorization Code Flow với PKCE và không lưu access token vào local/session storage.

Part 3 mặc định tại `http://127.0.0.1:8090`. Có thể cấu hình qua `.env`:

```text
VITE_PART3_API_URL=http://127.0.0.1:8090
VITE_KEYCLOAK_URL=http://127.0.0.1:8180
VITE_KEYCLOAK_REALM=honeypot
VITE_KEYCLOAK_CLIENT_ID=honeypot-dashboard
```

## Kiểm thử và build

```powershell
npm run test
npm run build
```

## Nguồn tham khảo

- T-Pot: <https://github.com/telekom-security/tpotce>
- Cowrie: <https://docs.cowrie.org/en/stable/README.html>
- OpenCanary: <https://github.com/thinkst/opencanary>
- Lucide: <https://lucide.dev/>
- Tailwind CSS Vite: <https://tailwindcss.com/docs/installation/using-vite>
- Apache ECharts npm: <https://echarts.apache.org/handbook/en/basics/import/>
- Keycloak JavaScript adapter: <https://www.keycloak.org/securing-apps/javascript-adapter>
