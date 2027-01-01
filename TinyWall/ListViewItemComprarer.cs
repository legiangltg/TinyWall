using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Windows.Forms;

namespace pylorak.TinyWall
{
    internal enum SortColumnKind
    {
        Text = 0,
        Numeric = 1,
        IpAddress = 2,
        DateTime = 3,
        ByteSize = 4
    }

    // Implements the manual sorting of items by columns.
    internal class ListViewItemComparer : IComparer<ListViewItem>, IComparer
    {
        private readonly ImageList? ImageList;
        private readonly SortColumnKind Kind;

        internal ListViewItemComparer(int column, ImageList? imageList = null, bool ascending = true, SortColumnKind kind = SortColumnKind.Text)
        {
            Column = column;
            Ascending = ascending;
            ImageList = imageList;
            Kind = kind;
        }

        public int Compare(ListViewItem x, ListViewItem y)
        {
            int order = Ascending ? +1 : -1;

            if (ImageList != null)
            {
                int deletedKey = ImageList.Images.IndexOfKey("deleted");
                if (x.ImageIndex != y.ImageIndex)
                {
                    if (x.ImageIndex == deletedKey)
                        return order * 1;
                    else if (y.ImageIndex == deletedKey)
                        return order * -1;
                }
            }

            string sa = (Column >= 0 && Column < x.SubItems.Count) ? (x.SubItems[Column].Text ?? string.Empty) : string.Empty;
            string sb = (Column >= 0 && Column < y.SubItems.Count) ? (y.SubItems[Column].Text ?? string.Empty) : string.Empty;

            int cmp = Kind switch
            {
                SortColumnKind.Numeric => CompareNumeric(sa, sb),
                SortColumnKind.IpAddress => CompareIp(sa, sb),
                SortColumnKind.DateTime => CompareDateTime(sa, sb),
                SortColumnKind.ByteSize => CompareByteSize(sa, sb),
                _ => String.Compare(sa, sb, StringComparison.CurrentCultureIgnoreCase)
            };

            return order * cmp;
        }

        private static int CompareNumeric(string a, string b)
        {
            bool pa = TryParseLeadingNumber(a, out double da);
            bool pb = TryParseLeadingNumber(b, out double db);
            if (pa && pb)
                return da.CompareTo(db);
            if (pa != pb)
                return pa ? -1 : 1;
            return String.Compare(a, b, StringComparison.CurrentCultureIgnoreCase);
        }

        internal static bool TryParseLeadingNumber(string text, out double val)
        {
            val = 0;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string cleaned = text.Trim().Replace(",", string.Empty);
            if (cleaned.EndsWith("%", StringComparison.Ordinal))
                cleaned = cleaned.Substring(0, cleaned.Length - 1).Trim();
            int dashIdx = cleaned.IndexOf('-');
            if (dashIdx > 0)
                cleaned = cleaned.Substring(0, dashIdx).Trim();

            return double.TryParse(cleaned, NumberStyles.Any, CultureInfo.InvariantCulture, out val)
                || double.TryParse(text.Trim(), NumberStyles.Any, CultureInfo.CurrentCulture, out val);
        }

        private static int CompareIp(string a, string b)
        {
            bool pa = TryExtractIp(a, out IPAddress? ipa);
            bool pb = TryExtractIp(b, out IPAddress? ipb);
            if (pa && pb && ipa != null && ipb != null)
            {
                byte[] ba = ipa.GetAddressBytes();
                byte[] bb = ipb.GetAddressBytes();
                if (ba.Length != bb.Length)
                    return ba.Length.CompareTo(bb.Length);
                for (int i = 0; i < ba.Length; ++i)
                {
                    int c = ba[i].CompareTo(bb[i]);
                    if (c != 0)
                        return c;
                }
                return String.Compare(a, b, StringComparison.OrdinalIgnoreCase);
            }
            if (pa != pb)
                return pa ? -1 : 1;
            return String.Compare(a, b, StringComparison.CurrentCultureIgnoreCase);
        }

        private static bool TryExtractIp(string text, out IPAddress? ip)
        {
            ip = null;
            if (string.IsNullOrWhiteSpace(text))
                return false;

            string candidate = text.Trim();
            int slash = candidate.IndexOf('/');
            if (slash > 0)
                candidate = candidate.Substring(0, slash).Trim();
            int space = candidate.IndexOf(' ');
            if (space > 0)
                candidate = candidate.Substring(0, space).Trim();

            return IPAddress.TryParse(candidate, out ip);
        }

        private static int CompareDateTime(string a, string b)
        {
            bool pa = DateTime.TryParse(a, CultureInfo.CurrentCulture, DateTimeStyles.AllowWhiteSpaces, out DateTime da)
                || DateTime.TryParse(a, CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out da);
            bool pb = DateTime.TryParse(b, CultureInfo.CurrentCulture, DateTimeStyles.AllowWhiteSpaces, out DateTime db)
                || DateTime.TryParse(b, CultureInfo.InvariantCulture, DateTimeStyles.AllowWhiteSpaces, out db);
            if (pa && pb)
                return da.CompareTo(db);
            if (pa != pb)
                return pa ? -1 : 1;
            return String.Compare(a, b, StringComparison.CurrentCultureIgnoreCase);
        }

        private static int CompareByteSize(string a, string b)
        {
            bool pa = PerProcessTrafficMonitor.TryParseFormattedBytes(a, out long ba);
            bool pb = PerProcessTrafficMonitor.TryParseFormattedBytes(b, out long bb);
            if (pa && pb)
                return ba.CompareTo(bb);
            if (pa != pb)
                return pa ? -1 : 1;
            return String.Compare(a, b, StringComparison.CurrentCultureIgnoreCase);
        }

        int IComparer.Compare(object x, object y)
        {
            if ((x is ListViewItem lx) && (y is ListViewItem ly))
                return Compare(lx, ly);
            else
                throw new ArgumentException($"Both arguments must by of type {nameof(ListViewItem)}.");
        }

        internal int Column { get; private set; } = 0;
        internal bool Ascending { get; set; } = true;
    }

    internal static class ListViewSortHelper
    {
        internal static void Attach(ListView listView, Func<int, SortColumnKind>? columnKindResolver = null, ImageList? imageList = null)
        {
            listView.ColumnClick += (_, e) =>
            {
                var old = listView.ListViewItemSorter as ListViewItemComparer;
                bool ascending = (old == null || old.Column != e.Column) || !old.Ascending;
                var kind = columnKindResolver?.Invoke(e.Column) ?? SortColumnKind.Text;

                var next = new ListViewItemComparer(e.Column, imageList, ascending, kind);
                listView.Sorting = SortOrder.None;
                listView.ListViewItemSorter = next;
                listView.Sort();

                for (int i = 0; i < listView.Columns.Count; ++i)
                {
                    string t = listView.Columns[i].Text;
                    if (t.EndsWith(" ▲", StringComparison.Ordinal) || t.EndsWith(" ▼", StringComparison.Ordinal))
                        t = t.Substring(0, t.Length - 2);
                    if (i == e.Column)
                        t += ascending ? " ▲" : " ▼";
                    if (!string.Equals(listView.Columns[i].Text, t, StringComparison.Ordinal))
                        listView.Columns[i].Text = t;
                }
            };
        }
    }
}
