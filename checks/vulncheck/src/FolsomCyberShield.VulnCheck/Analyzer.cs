namespace FolsomCyberShield.VulnCheck;

public static class Analyzer
{
    public static async Task<VulnReport> BuildAsync(
        DevicePicture picture,
        VisitAnswers answers,
        IFeedSource feeds,
        string feedNote,
        bool redact,
        CancellationToken cancellationToken)
    {
        var kevBody = await feeds.GetKevAsync(cancellationToken);
        var kev = kevBody.Found ? KevCatalog.Parse(kevBody.Json) : KevCatalog.Empty;
        var rows = new List<FindingRow>();
        var checkedItems = new List<CheckedItem>();
        var today = DateOnly.FromDateTime(answers.Generated.DateTime);

        if (picture.Os is not null)
        {
            await CheckTarget(picture.Os, picture, feeds, kev, kevBody.Found, today, rows, checkedItems, cancellationToken);
        }
        foreach (var target in picture.Software)
        {
            await CheckTarget(target, picture, feeds, kev, kevBody.Found, today, rows, checkedItems, cancellationToken);
        }
        rows.AddRange(picture.Config);

        var report = new VulnReport
        {
            Sample = picture.Sample,
            Redacted = redact,
            DeviceLabel = answers.DeviceLabel,
            Generated = answers.GeneratedText,
            FeedNote = feedNote,
            Header = Header(answers, redact, picture),
            Checked = checkedItems,
            Findings = rows
        };
        return report;
    }

    private static async Task CheckTarget(
        SoftwareTarget target,
        DevicePicture picture,
        IFeedSource feeds,
        KevCatalog kev,
        bool kevLoaded,
        DateOnly today,
        List<FindingRow> rows,
        List<CheckedItem> checkedItems,
        CancellationToken cancellationToken)
    {
        if (target.Uncertain || target.Cpe is null)
        {
            var why = string.IsNullOrWhiteSpace(target.Reason)
                ? "The version or the CPE match is not certain, so it was not sent to NVD."
                : target.Reason;
            rows.Add(FindingRow.Verify(picture.DeviceLabel, target.Software, why));
            checkedItems.Add(new CheckedItem { Software = target.Software, Result = "verify" });
            await AddEol(target, picture, feeds, today, rows, cancellationToken);
            return;
        }

        var body = await feeds.GetNvdAsync(target.Cpe.ParameterName, target.Cpe.Cpe, cancellationToken);
        if (!body.Found)
        {
            rows.Add(FindingRow.Verify(picture.DeviceLabel, target.Software, "The vulnerability feed could not be read for this product. Check it by hand."));
            checkedItems.Add(new CheckedItem { Software = target.Software, Result = "verify" });
        }
        else if (CpeMatcher.IsTruncated(body.Json))
        {
            var hits = Confirmed(target, picture, body.Json);
            var known = string.Join(", ", hits.Select(hit => hit.Id).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(id => id, StringComparer.Ordinal));
            var why = known.Length == 0
                ? "The feed was cut off before every matching entry could be read."
                : "The feed was cut off. These were confirmed before that: " + known + ".";
            rows.Add(FindingRow.Verify(picture.DeviceLabel, target.Software, why));
            checkedItems.Add(new CheckedItem { Software = target.Software, Result = "verify" });
        }
        else
        {
            var hits = Confirmed(target, picture, body.Json);
            var exact = hits.Where(hit => hit.Confidence == HitConfidence.Exact).ToList();
            var onlyVerify = hits.Count > 0 && exact.Count == 0;
            if (onlyVerify)
            {
                rows.Add(FindingRow.Verify(picture.DeviceLabel, target.Software, "The feed listed this product without a version bound, so the match is not certain."));
                checkedItems.Add(new CheckedItem { Software = target.Software, Result = "verify" });
            }
            else if (exact.Count == 0)
            {
                checkedItems.Add(new CheckedItem { Software = target.Software, Result = "no matching CVE in the feed" });
            }
            else
            {
                rows.Add(CveRow(picture.DeviceLabel, target, exact, kev, kevLoaded));
                checkedItems.Add(new CheckedItem { Software = target.Software, Result = "matching CVE" });
            }
        }

        await AddEol(target, picture, feeds, today, rows, cancellationToken);
    }

    private static List<CveHit> Confirmed(SoftwareTarget target, DevicePicture picture, string json)
    {
        var identity = CpeIdentity.Parse(target.Cpe!.Cpe);
        if (identity is null)
        {
            return new List<CveHit>();
        }
        return CpeMatcher.Match(target.Version, identity.Vendor, identity.Product, json, picture.OsHint).ToList();
    }

    private static FindingRow CveRow(string device, SoftwareTarget target, List<CveHit> hits, KevCatalog kev, bool kevLoaded)
    {
        var ids = hits.Select(hit => hit.Id).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(id => id, StringComparer.Ordinal).ToList();
        var display = string.Join(", ", ids);
        var top = hits.OrderByDescending(hit => CpeMatcher.SeverityRank(hit.Severity)).ThenByDescending(hit => hit.Score).First();
        var inKev = ids.Any(id => kev.Contains(id));
        var kevColumn = !kevLoaded ? "verify" : inKev ? "yes" : "no";
        var why = inKev
            ? "CISA lists " + (ids.Count > 1 ? "at least one of these" : "this") + " as a known exploited vulnerability. It has been used in real attacks, so it should be patched first."
            : "The installed version falls in the affected range published for " + display + ". The highest severity in that list is " + top.Severity + ".";
        if (!kevLoaded)
        {
            why += " The CISA known-exploited list was not available, so that column is verify.";
        }
        return new FindingRow
        {
            Finding = $"{target.PlainName} {target.Version} matches {ids.Count.ToString(CultureInfo.InvariantCulture)} listed vulnerability {(ids.Count == 1 ? "entry" : "entries")}: {display}.",
            Device = device,
            Software = target.Software,
            CveDisplay = display,
            Kev = kevColumn,
            Severity = top.Severity,
            Why = why,
            Fix = $"Update {target.PlainName} to the current version from the vendor, then confirm the version changed. This tool does not install updates."
        };
    }

    private static async Task AddEol(
        SoftwareTarget target,
        DevicePicture picture,
        IFeedSource feeds,
        DateOnly today,
        List<FindingRow> rows,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(target.EolSlug) || target.EolKeys.Count == 0)
        {
            if (target.AssessmentSupportEnded && !string.IsNullOrWhiteSpace(target.AssessmentSupportSummary))
            {
                rows.Add(EolRow(picture.DeviceLabel, target, target.AssessmentSupportDate, target.AssessmentSupportSummary));
            }
            return;
        }
        var body = await feeds.GetEolAsync(target.EolSlug, cancellationToken);
        var status = body.Found
            ? EolCalendar.Evaluate(body.Json, target.EolKeys, target.EditionGroup, today)
            : EolStatus.NotSure();
        if (status.Kind == EolKind.Ended)
        {
            var date = string.IsNullOrWhiteSpace(status.Date) ? target.AssessmentSupportDate : status.Date;
            var summary = string.IsNullOrWhiteSpace(date)
                ? $"{target.PlainName} is past its end of updates."
                : $"{target.PlainName} is past its end of updates ({date}).";
            rows.Add(EolRow(picture.DeviceLabel, target, date, summary));
            return;
        }
        if (status.Kind == EolKind.Unknown && target.AssessmentSupportEnded && !string.IsNullOrWhiteSpace(target.AssessmentSupportSummary))
        {
            rows.Add(EolRow(picture.DeviceLabel, target, target.AssessmentSupportDate, target.AssessmentSupportSummary));
        }
    }

    private static FindingRow EolRow(string device, SoftwareTarget target, string? date, string summary)
    {
        var when = string.IsNullOrWhiteSpace(date) ? "a date that has passed" : date;
        return FindingRow.Config(
            device,
            summary,
            target.Software,
            "High",
            "The vendor is no longer publishing fixes for this release, so newly found holes stay open. The end date used here is " + when + ".",
            "Move to a version that is still in support. This check cannot see paid Extended Security Updates.");
    }

    public static Dictionary<string, string> Header(VisitAnswers answers, bool redact, DevicePicture? picture = null)
    {
        if (redact)
        {
            return new Dictionary<string, string>
            {
                ["deviceLabel"] = answers.DeviceLabel,
                ["generated"] = answers.GeneratedText
            };
        }
        var header = new Dictionary<string, string>
        {
            ["clientName"] = answers.ClientName,
            ["contactPerson"] = answers.ContactPerson,
            ["contactInfo"] = answers.ContactInfo,
            ["deviceLabel"] = answers.DeviceLabel,
            ["deviceUser"] = answers.DeviceUser,
            ["location"] = answers.Location,
            ["authorizationOnFile"] = "Yes",
            ["concern"] = answers.Concern,
            ["technician"] = answers.Technician,
            ["generated"] = answers.GeneratedText
        };
        if (!string.IsNullOrWhiteSpace(picture?.SignedInUser))
        {
            header["signedInUser"] = picture.SignedInUser;
        }
        if (!string.IsNullOrWhiteSpace(picture?.ElevatedAs))
        {
            header["elevatedAs"] = picture.ElevatedAs;
        }
        return header;
    }

    public static IEnumerable<string> ForbiddenTokens(VisitAnswers answers, DevicePicture picture)
    {
        // The concern is free text and often names a product ("Chrome popups"), so it is not used as a block list.
        // Location words such as "home" and "office" are too common to use as a block list.
        return new[]
        {
            answers.ClientName,
            answers.ContactPerson,
            answers.ContactInfo,
            answers.DeviceUser,
            answers.Technician
        }.Concat(picture.IdentityTokens).Where(token => !string.IsNullOrWhiteSpace(token));
    }
}
