namespace NetWatch.Models;

/// <summary>One slice of a pie chart: a label and its total bytes.</summary>
public sealed class PieSlice
{
    public string Label { get; set; } = "";
    public long Value { get; set; }
}
