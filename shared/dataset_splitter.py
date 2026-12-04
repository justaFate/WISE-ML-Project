"""Tiện ích chuẩn bị dữ liệu AWID3: chuyển đổi CSV -> Parquet, sinh Data Card và chia tách theo thời gian (Anti-Leakage Temporal Split)."""

import re
from pathlib import Path

import numpy as np
import pandas as pd

from shared.config import LABEL_COLUMN, SEED, TIME_COLUMN


def _sort_key(path: Path):
    match = re.search(r"(\d+)$", path.stem)
    return (path.parent.name, int(match.group(1)) if match else -1)


def convert_csv_folder_to_parquet(source_dir: str | Path, output_dir: str | Path) -> None:
    """Chuyển đổi thư mục chứa các tệp CSV gốc của AWID3 sang Parquet (nén ZSTD) kèm thống kê Data Card."""
    source, output = Path(source_dir), Path(output_dir)
    files = sorted(source.rglob("*.csv"), key=_sort_key)
    if not files:
        raise FileNotFoundError(f"Không tìm thấy tệp .csv nào dưới {source}")

    file_rows, column_stats = [], {}
    for path in files:
        dataframe = pd.read_csv(path, encoding="ISO-8859-1", low_memory=False)
        if LABEL_COLUMN not in dataframe:
            raise ValueError(f"{path}: thiếu cột {LABEL_COLUMN}")
        destination = output / path.parent.name / (path.stem + ".parquet")
        destination.parent.mkdir(parents=True, exist_ok=True)
        dataframe.to_parquet(destination, compression="zstd", index=False)

        timestamps = pd.to_numeric(dataframe[TIME_COLUMN], errors="coerce")
        file_rows.append({
            "folder": path.parent.name,
            "file": path.name,
            "rows": len(dataframe),
            "time_min": timestamps.min(),
            "time_max": timestamps.max(),
            "time_sorted": bool(timestamps.is_monotonic_increasing),
            "labels": dataframe[LABEL_COLUMN].value_counts().to_dict(),
        })
        for column in dataframe.columns:
            stats = column_stats.setdefault(column, {"rows": 0, "nulls": 0, "dtypes": set()})
            stats["rows"] += len(dataframe)
            stats["nulls"] += int(dataframe[column].isna().sum())
            stats["dtypes"].add(str(dataframe[column].dtype))

    pd.DataFrame(file_rows).to_csv(output / "data_card_files.csv", index=False)
    pd.DataFrame([
        {
            "column": column,
            "null_ratio": stats["nulls"] / stats["rows"],
            "dtypes": "|".join(sorted(stats["dtypes"])),
        }
        for column, stats in column_stats.items()
    ]).to_csv(output / "data_card_columns.csv", index=False)


def assign_temporal_splits(
    labels: np.ndarray,
    timestamps: np.ndarray,
    train_fraction: float = 0.70,
    validation_fraction: float = 0.15,
    gap_fraction: float = 0.0,
    train_cap_per_label: int | None = None,
    seed: int = SEED,
) -> np.ndarray:
    """Chia tập dữ liệu theo trật tự thời gian trong từng nhãn (0=train, 1=val, 2=test, -1=bỏ qua)."""
    split = np.full(len(labels), -1, dtype="int8")
    generator = np.random.default_rng(seed)
    for label in pd.unique(labels):
        positions = np.flatnonzero(labels == label)
        ordered = positions[np.argsort(timestamps[positions], kind="stable")]
        count = len(ordered)
        gap_rows = int(count * gap_fraction)
        train_end = int(count * train_fraction)
        validation_end = int(count * (train_fraction + validation_fraction))
        train_rows = ordered[:train_end]
        if train_cap_per_label and len(train_rows) > train_cap_per_label:
            train_rows = generator.choice(train_rows, train_cap_per_label, replace=False)
        split[train_rows] = 0
        split[ordered[train_end + gap_rows:validation_end]] = 1
        split[ordered[validation_end + gap_rows:]] = 2
    split[np.isnan(timestamps)] = -1
    return split


def split_parquet_temporal(
    source: str | Path,
    output_directory: str | Path,
    train_cap_per_label: int | None = None,
    gap_fraction: float = 0.0,
    batch_size: int = 200_000,
) -> dict[str, int]:
    """Chia tệp Parquet AWID3 theo luồng sang train.parquet, val.parquet, test.parquet."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    parquet = pq.ParquetFile(source)
    key = parquet.read(columns=[LABEL_COLUMN, TIME_COLUMN]).to_pandas()
    timestamps = pd.to_numeric(key[TIME_COLUMN], errors="coerce").to_numpy(dtype="float64")
    split = assign_temporal_splits(
        key[LABEL_COLUMN].to_numpy(),
        timestamps,
        gap_fraction=gap_fraction,
        train_cap_per_label=train_cap_per_label,
    )
    del key, timestamps

    output_directory = Path(output_directory)
    output_directory.mkdir(parents=True, exist_ok=True)
    names = ("train", "val", "test")
    writers, offset = {}, 0

    for batch in parquet.iter_batches(batch_size=batch_size):
        table = pa.Table.from_batches([batch])
        part = split[offset:offset + len(table)]
        offset += len(table)
        for index, name in enumerate(names):
            rows = np.flatnonzero(part == index)
            if len(rows) == 0:
                continue
            if name not in writers:
                writers[name] = pq.ParquetWriter(
                    output_directory / f"{name}.parquet",
                    table.schema,
                    compression="zstd",
                )
            writers[name].write_table(table.take(pa.array(rows)))
    for writer in writers.values():
        writer.close()
    return {name: int((split == index).sum()) for index, name in enumerate(names)}
