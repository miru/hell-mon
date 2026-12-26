import { useQueryClient } from "@tanstack/react-query";
import { MotionConfig } from "motion/react";
import { useCallback, useEffect, useRef } from "react";
import { checkSession, useAuth } from "./auth";
import { ArrivalNotice } from "./components/ArrivalNotice";
import { AuditNotice } from "./components/AuditNotice";
import { GeoCredit } from "./components/GeoCredit";
import { FilterBar } from "./components/FilterBar";
import { Login } from "./components/Login";
import { RepDefs } from "./components/Rep";
import { reconnect, touchNow, useBatches, useLive } from "./live";
import { useLoc } from "./nav";
import { BlocksPage } from "./pages/BlocksPage";
import { EventsPage } from "./pages/EventsPage";
import { IpPage } from "./pages/IpPage";
import { MapPage } from "./pages/MapPage";
import { AccountPage } from "./pages/AccountPage";
import { AuditPage } from "./pages/AuditPage";
import { Overview } from "./pages/Overview";

/** 新着が届いたら集計を読み直す。続けて届いても 5 秒に 1 回まで */
function useRefreshOnBatch() {
  const client = useQueryClient();
  const live = useLive();
  const last = useRef(0);
  const pending = useRef(0);

  const refresh = useCallback(() => {
    last.current = Date.now();
    pending.current = 0;
    touchNow();
    void client.invalidateQueries();
  }, [client]);

  useBatches(
    useCallback(() => {
      if (pending.current) return;
      const wait = Math.max(0, 5000 - (Date.now() - last.current));
      pending.current = window.setTimeout(refresh, wait);
    }, [refresh]),
  );

  // 新着が無くても、相対の期間の窓は時間とともに動く
  useEffect(() => {
    if (!live.on) return;
    const timer = window.setInterval(refresh, 60_000);
    return () => window.clearInterval(timer);
  }, [live.on, refresh]);
}

export function App() {
  const auth = useAuth();
  useEffect(() => {
    void checkSession();
  }, []);

  if (auth === "checking") return null;
  if (auth === "out") return <Login />;
  return <Dashboard />;
}

function Dashboard() {
  const { path } = useLoc();
  const client = useQueryClient();
  useRefreshOnBatch();

  // ログインした直後: 断られていた読み込みと新着の接続をやり直す
  useEffect(() => {
    reconnect();
    void client.invalidateQueries();
  }, [client]);

  let page = <Overview />;
  if (path.startsWith("/ip/")) page = <IpPage ip={decodeURIComponent(path.slice(4))} />;
  else if (path === "/events") page = <EventsPage />;
  else if (path === "/blocks") page = <BlocksPage />;
  else if (path === "/map") page = <MapPage />;
  else if (path === "/audit") page = <AuditPage />;
  else if (path === "/account") page = <AccountPage />;

  return (
    <MotionConfig reducedMotion="user">
      <RepDefs />
      <FilterBar />
      <ArrivalNotice />
      <AuditNotice />
      {page}
      <GeoCredit />
    </MotionConfig>
  );
}
