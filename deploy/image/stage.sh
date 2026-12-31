#!/bin/sh
# Collects the content of the image in FOLDER. The other arguments are the programs of the core.
set -eu
cd "$(dirname "$0")/../.."

folder=$1
shift
rm -rf "$folder"
mkdir -p "$folder/home" "$folder/programs"

strip -o "$folder/aws-pipeline" target/release/aws-pipeline
cp deploy/image/storage-worker "$folder/"
for program in "$@"; do
    install -D "core/.bazel/bin/$program/$program" "$folder/programs/$program/$program"
done

uv export --quiet --locked --no-dev --no-editable --package storage-worker --output-file "$folder/requirements.txt"
uv pip install --quiet --python-version 3.12 --python-platform x86_64-manylinux_2_28 --target "$folder/python" \
    --requirement "$folder/requirements.txt"
rm -r "$folder/requirements.txt" "$folder/python/bin"

# A container must not have to fetch code when it starts.
HOME="$folder/home" PYTHONPATH="$folder/python" python3 -c \
    'import duckdb; [duckdb.execute(f"INSTALL {name}") for name in ("httpfs", "aws")]'
chmod -R a+rX "$folder"
