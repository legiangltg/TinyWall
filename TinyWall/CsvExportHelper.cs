using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal static class CsvExportHelper
    {
        internal static string EscapeCsv(string? value)
        {
            if (string.IsNullOrEmpty(value))
                return string.Empty;

            bool needsQuotes = false;
            for (int i = 0; i < value!.Length; ++i)
            {
                char c = value[i];
                if ((c == ',') || (c == '"') || (c == '\r') || (c == '\n'))
                {
                    needsQuotes = true;
                    break;
                }
            }

            if (!needsQuotes)
                return value;

            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }

        internal static void ExportWithDialog(IWin32Window owner, string defaultFileName, IReadOnlyList<string> headers, IEnumerable<string[]> rows)
        {
            using var sfd = new SaveFileDialog
            {
                Filter = "CSV files (*.csv)|*.csv|All files (*.*)|*.*",
                DefaultExt = "csv",
                FileName = defaultFileName
            };
            if (sfd.ShowDialog(owner) != DialogResult.OK)
                return;

            try
            {
                using var sw = new StreamWriter(sfd.FileName, false, new UTF8Encoding(true));
                sw.WriteLine(JoinRow(headers));
                int count = 0;
                foreach (var row in rows)
                {
                    sw.WriteLine(JoinRow(row));
                    count++;
                }

                MessageBox.Show(owner, $"Exported {count:N0} row(s) to {sfd.FileName}.", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(owner, $"Export failed: {ex.Message}", Resources.Messages.TinyWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private static string JoinRow(IReadOnlyList<string> cells)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < cells.Count; ++i)
            {
                if (i > 0)
                    sb.Append(',');
                sb.Append(EscapeCsv(cells[i]));
            }
            return sb.ToString();
        }
    }
}
