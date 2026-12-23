# Design notes

## From raw rows to a review report

The command-line input is JSON. `analyse_logs` first separates accepted records from rejected records and attaches an index and explanation to each rejection. The four analysis functions then work on accepted records. Direct callers of the timeline, first-access and window functions should validate their input first.

Validation deliberately rejects boolean timestamps, even though Python considers `bool` a subclass of `int`. Access-event identifiers need at least four characters, whereas a door event still needs a string field but may leave it empty. No deduplication occurs because repeated events can be relevant to a timeline.

## Stable event reconstruction

The first-access lookup replaces a saved entry only when an earlier timestamp appears. Equal timestamps keep the first input occurrence. Timelines use Python's stable sort on the timestamp, so equal-time rows remain in input order there as well.

## Distinct-identifier windows

Denied events are grouped by location and sorted by time. A left and right boundary describe the active window. A counter tracks how many events belong to each identifier; expired events decrement that counter, and an identifier is removed when its count reaches zero.

Three distinct keys in the counter are sufficient to flag that location. The search stops after its first match and returns sorted location names. A sequence such as `A, A, B, B, C` can qualify even though no consecutive triple contains three distinct identifiers. Checking only consecutive triples would miss that case.

Grouping and window movement are linear after sorting. Each denied event enters and leaves the active window at most once, making total time O(n log n) and storage O(n).

## Regression checks

The suite covers malformed records, duplicate rejections, positive-time validation, event subsets, stable equal-time handling, exact window endpoints, repeated identifiers, independent locations and unchanged inputs. It also generates 150 small deterministic datasets and compares flagged locations with all possible three-event combinations. Command-line tests run the actual module in a separate process and check both usable reports and clear input errors.

The provided data is synthetic. No operational detection rate, false-positive rate or processing benchmark is asserted.
