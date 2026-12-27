import { useEffect, useRef, useState, type RefObject } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { LogOut, TriangleAlert } from "lucide-react";
import "./ExitConfirmation.css";

const appWindow = getCurrentWindow();

type Props = {
  dialogRef: RefObject<HTMLDialogElement>;
  activity?: string;
};

export function ExitConfirmation({ dialogRef, activity }: Props) {
  const closing = useRef(false);
  const [error, setError] = useState("");

  useEffect(() => {
    // React may clean up this effect before Tauri finishes registering it.
    const listener = appWindow
      .onCloseRequested((event) => {
        event.preventDefault();
        const dialog = dialogRef.current;
        if (!dialog || closing.current) return;
        if (!dialog.open) dialog.showModal();
        // Windows can also request a close from the taskbar while minimized.
        void appWindow
          .isMinimized()
          .then((minimized) =>
            minimized && dialog.open ? appWindow.unminimize() : undefined,
          )
          .catch(() => {});
      })
      .catch((reason) => {
        console.error("Could not register the window close handler", reason);
      });
    return () => {
      void listener.then((unlisten) => unlisten?.());
    };
  }, [dialogRef]);

  async function confirmExit() {
    if (closing.current) return;
    closing.current = true;
    try {
      // Calling close() here would trigger the confirmation a second time.
      window.dispatchEvent(new Event("vamphunt:save"));
      await appWindow.destroy();
    } catch {
      closing.current = false;
      setError("VampHunt could not close. Please try again.");
    }
  }

  return (
    <dialog
      ref={dialogRef}
      className="exit-confirmation"
      aria-labelledby="exit-title"
      aria-describedby="exit-message"
      onCancel={(event) => {
        if (closing.current) event.preventDefault();
      }}
      onClose={() => setError("")}
    >
      <div className="exit-content">
        <span className={activity ? "exit-symbol warning" : "exit-symbol"}>
          {activity ? <TriangleAlert size={20} /> : <LogOut size={20} />}
        </span>
        <div>
          <h2 id="exit-title">Exit VampHunt?</h2>
          <p id="exit-message" aria-live="polite">
            {activity
              ? activity + " Exiting now may leave results incomplete."
              : "Are you sure you want to exit? Any unsaved changes will be lost."}
          </p>
          {error && <p role="alert">{error}</p>}
        </div>
      </div>
      <div className="exit-actions">
        <button
          type="button"
          onClick={() => {
            if (!closing.current) dialogRef.current?.close();
          }}
        >
          Cancel
        </button>
        <button type="button" className="exit-confirm" onClick={confirmExit}>
          Exit VampHunt
        </button>
      </div>
    </dialog>
  );
}
