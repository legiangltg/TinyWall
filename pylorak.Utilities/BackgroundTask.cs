using System;
using System.Threading;
using System.Threading.Tasks;

namespace pylorak.Utilities
{
    public sealed class BackgroundTask : Disposable
    {
        private CancellationTokenSource CancellationSource;
        private Task? UserTask;

        public BackgroundTask()
        {
            CancellationSource = new CancellationTokenSource();
            CancellationToken = CancellationSource.Token;
        }

        public CancellationToken CancellationToken { private set; get; }

        private void CancelTask(bool rearm)
        {
            try
            {
                try { CancellationSource.Cancel(); } catch (ObjectDisposedException) { }
                UserTask?.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            { }
            catch (ObjectDisposedException)
            { }
            finally
            {
                UserTask?.Dispose();
                UserTask = null;
                try { CancellationSource.Dispose(); } catch { }
            }

            if (rearm)
            {
                CancellationSource = new CancellationTokenSource();
                CancellationToken = CancellationSource.Token;
            }
        }

        public void CancelTask()
        {
            CancelTask(true);
        }

        public void Restart(Action action)
        {
            CancelTask(true);
            UserTask = Task.Run(action, CancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            if (disposing)
                CancelTask(false);

            base.Dispose(disposing);
        }
    }
}
