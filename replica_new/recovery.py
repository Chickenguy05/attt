from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from checksum import calculate_chain_checksum
from manager import ReplicaChainManager
from peer_sync import PeerChain, choose_best_chain, fetch_peer_chain, trigger_leader_recovery
from storage import JSONChainStorage, StorageError, safe_write_json
from verify import verify_chain

logger = logging.getLogger(__name__)


class RecoveryFailed(RuntimeError):
    pass


class RecoveryManager:
    def __init__(self, root_dir: Path, storage: JSONChainStorage, manager: ReplicaChainManager) -> None:
        self.root_dir = root_dir
        self.storage = storage
        self.manager = manager
        self.leader_url = os.environ.get("LEADER_URL", "").strip()
        self.peer_urls = [u.strip() for u in os.environ.get("PEER_REPLICAS", "").split(",") if u.strip()]

    def _archive(self, payload: dict[str, Any]) -> Path:
        ts = int(time.time())
        out_dir = self.root_dir / "corrupted"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"blockchain_corrupted_{ts}.json"
        safe_write_json(path, payload)
        return path

    def _archive_corrupted_storage(self, exc: Exception) -> Path:
        ts = int(time.time())
        out_dir = self.root_dir / "corrupted"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"blockchain_corrupted_{ts}.json"
        try:
            raw = self.storage.path.read_text(encoding="utf-8", errors="replace")
            path.write_text(raw, encoding="utf-8", newline="\n")
        except Exception:
            logger.exception("Failed to archive corrupted storage file %s", self.storage.path)
            raise RecoveryFailed(f"Cannot archive corrupted blockchain file: {exc}") from exc
        return path

    def _archive_current(self) -> Path:
        try:
            current = self.storage.load()
            return self._archive(current)
        except StorageError as exc:
            logger.warning("Local blockchain.json is corrupted; archiving invalid file before recovery: %s", exc)
            return self._archive_corrupted_storage(exc)

    def recover_from_backup(self) -> dict[str, Any]:
        archived = self._archive_current()
        backup_path = self.storage.backup_path
        if not backup_path.exists():
            raise RecoveryFailed("No backup available")
        backup: Any
        try:
            backup = json.loads(backup_path.read_text(encoding="utf-8"))
            if isinstance(backup, list):
                backup = {"chain": backup, "last_update": time.time()}
        except Exception as exc:
            raise RecoveryFailed(f"Failed to read backup: {exc}") from exc

        chain = backup.get("chain") if isinstance(backup, dict) else None
        if not isinstance(chain, list):
            raise RecoveryFailed("Backup format invalid")
        ok, bad, reason = verify_chain(chain)
        if not ok:
            raise RecoveryFailed(f"Backup chain invalid at {bad}: {reason}")

        self.manager.replace_chain(chain)
        logger.warning("Recovered chain from backup (len=%s). Archived=%s", len(chain), archived)
        return {"status": "recovered_from_backup", "archived": str(archived), "new_length": len(chain)}

    def recover_from_network(self) -> dict[str, Any]:
        archived = self._archive_current()

        sources: list[str] = []
        if self.leader_url:
            sources.append(self.leader_url)
        sources.extend(self.peer_urls)
        sources = list(dict.fromkeys([s.rstrip("/") for s in sources if s.strip()]))
        if not sources:
            raise RecoveryFailed("No network sources configured (LEADER_URL / PEER_REPLICAS)")

        peers: list[PeerChain] = []
        for url in sources:
            st = fetch_peer_chain(url)
            peers.append(st)
            if st.ok:
                logger.info("Peer OK %s len=%s checksum=%s", st.url, st.length, st.checksum)
            else:
                logger.warning("Peer invalid %s reason=%s", st.url, st.reason)

        chosen, how = choose_best_chain(peers)
        if chosen is None:
            raise RecoveryFailed("No valid chain from network peers")

        ok, bad, reason = verify_chain(chosen)
        if not ok:
            raise RecoveryFailed(f"Chosen chain invalid at {bad}: {reason}")

        self.manager.replace_chain(chosen)
        logger.warning("Recovered chain from network (%s). Archived=%s len=%s", how, archived, len(chosen))
        return {
            "status": "recovered_from_network",
            "how": how,
            "archived": str(archived),
            "sources": [{"url": p.url, "ok": p.ok, "reason": p.reason, "length": p.length} for p in peers],
            "new_length": len(chosen),
        }

    @staticmethod
    def _prefix_hashes_match(local: list[dict[str, Any]], remote: list[dict[str, Any]], n: int) -> bool:
        if n <= 0:
            return True
        if len(local) < n or len(remote) < n:
            return False
        for i in range(n):
            if str(local[i].get("hash")) != str(remote[i].get("hash")):
                return False
        return True

    def sync_from_leader(self) -> dict[str, Any]:
        """
        Đồng bị định kỳ với Leader (GET /chain).
        - Local hỏng/rỗng: lấy nguyên chain từ leader (đã verify trong fetch_peer_chain).
        - Leader dài hơn và khớp prefix: kéo bản mới.
        - Cùng độ dài nhưng checksum khác: tuỳ SYNC_TRUST_LEADER.
        - Fork (prefix không khớp): tuỳ SYNC_TRUST_LEADER — nếu tin leader thì ghi đè.
        - Leader ngắn hơn local: không hạ cấp (leader có thể đang chậm).
        """
        url = self.leader_url
        if not url:
            return {"skipped": True, "reason": "no LEADER_URL", "replaced": False}

        peer = fetch_peer_chain(url)
        remote = peer.chain
        try:
            local = list(self.storage.load().get("chain") or [])
        except StorageError as exc:
            logger.warning("Local blockchain.json invalid or corrupted: %s", exc)
            local = []
            local_ok = False
        else:
            local_ok, _, _ = verify_chain(local) if local else (False, None, "empty")

        if not peer.ok or remote is None:
            logger.warning("Leader chain invalid or unreachable: %s", peer.reason)
            if local_ok:
                recovered, recover_reason, recover_payload = trigger_leader_recovery(self.leader_url)
                logger.warning("Trigger leader recover because leader invalid and replica valid: %s", recover_reason)
                if not recovered:
                    return {"ok": False, "reason": recover_reason, "replaced": False, "leader_recover": False}
                # retry after leader recovery
                peer = fetch_peer_chain(self.leader_url)
                if not peer.ok or peer.chain is None:
                    return {"ok": False, "reason": "leader_recovered_but_fetch_failed", "replaced": False, "leader_recover": True, "recover_payload": recover_payload}
                remote = peer.chain
            else:
                recovered, recover_reason, recover_payload = trigger_leader_recovery(self.leader_url)
                logger.warning("Trigger leader recover because both leader and replica invalid: %s", recover_reason)
                if not recovered:
                    return {"ok": False, "reason": recover_reason, "replaced": False, "leader_recover": False}
                peer = fetch_peer_chain(self.leader_url)
                if not peer.ok or peer.chain is None:
                    return {"ok": False, "reason": "leader_recovered_but_fetch_failed", "replaced": False, "leader_recover": True, "recover_payload": recover_payload}
                remote = peer.chain

        local_chk = calculate_chain_checksum(local) if local else None
        remote_chk = peer.checksum

        # Local invalid or empty → lấy nguyên chain từ leader.
        if not local_ok:
            self.manager.replace_chain(remote)
            logger.info("Đồng bộ leader: thay toàn bộ chain vì local không hợp lệ hoặc rỗng, len=%s", len(remote))
            return {"ok": True, "action": "full_replace_invalid_local", "replaced": True, "length": len(remote)}

        if remote_chk == local_chk:
            return {"ok": True, "action": "noop_identical", "replaced": False}

        # Cả hai hợp lệ nhưng khác nhau -> replica tuân theo leader, ghi đè ngay lập tức.
        self.manager.replace_chain(remote)
        logger.warning(
            "Đồng bộ leader: local và leader khác nhau nhưng đều hợp lệ — đã ghi đè theo leader len=%s",
            len(remote),
        )
        return {"ok": True, "action": "replace_diff_valid", "replaced": True, "length": len(remote)}

    def recover(self) -> dict[str, Any]:
        try:
            return self.recover_from_backup()
        except RecoveryFailed as exc:
            logger.warning("Backup recovery failed: %s", exc)
        return self.recover_from_network()
