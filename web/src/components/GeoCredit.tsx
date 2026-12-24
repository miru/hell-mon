import { useEffect, useState } from "react";
import { get, type Sources } from "../api";

/** データベースの入れ替えに気付くための読み直しの間隔 */
const RECHECK = 10 * 60_000;

/**
 * 国、都市、組織を引いたデータベースの出どころ。国や組織はほとんどのページに出るので、どのページでも下に出す。
 * DB-IP の Lite は、結果を出すページに db-ip.com へのリンクを付ける決まり
 */
export function GeoCredit() {
  const [kinds, setKinds] = useState<string[]>([]);
  useEffect(() => {
    let alive = true;
    const read = () =>
      get<Sources>("/sources", {}).then(
        (s) => alive && setKinds([s.geoip, s.asn].filter((db) => db !== null).map((db) => db.kind)),
        // 読めなければ、前に読んだものを出したままにして次の回にまた読む
        () => undefined,
      );
    void read();
    const timer = window.setInterval(read, RECHECK);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, []);
  if (kinds.length === 0) return null;
  const others = kinds.filter((kind) => !kind.startsWith("DBIP"));
  return (
    <footer className="credit">
      国、都市、組織はアドレスからの推定です。データ:{" "}
      {others.length < kinds.length && (
        <a href="https://db-ip.com" target="_blank" rel="noreferrer">
          IP Geolocation by DB-IP
        </a>
      )}
      {others.length > 0 && ` ${others.join("、")}`}
    </footer>
  );
}
