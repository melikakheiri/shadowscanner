import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "ShadowScanner – داشبورد ارزیابی کیفیت شواهد امنیتی",
  description:
    "سیستم هوشمند ارزیابی کیفیت شواهد یافته‌های امنیتی، کاهش گزارش‌های گمراه‌کننده و افزایش اعتبار گزارش‌ها",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="fa" dir="rtl">
      <body className="min-h-screen bg-[#030806] text-[#d5fff0] antialiased">
        <div className="relative z-10">{children}</div>
      </body>
    </html>
  );
}
