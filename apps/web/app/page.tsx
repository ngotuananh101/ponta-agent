export default function HomePage() {
  return (
    <main className="mx-auto flex min-h-screen w-full max-w-2xl flex-col justify-center gap-4 p-6">
      <h1 className="text-3xl font-semibold">Ponta Agent</h1>
      <p>Bản cài một chủ, tự triển khai. Khung PA-001 đang được kiểm chứng.</p>
      <p>
        Kiểm tra hệ thống tại <code>/api/health</code>.
      </p>
    </main>
  );
}
