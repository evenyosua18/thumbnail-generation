# Thumbnail Generation

Generates thumbnails from remote video and image URLs. Uses **ffmpeg** for videos and either **ffmpeg** or **libvips** for images. Smart seek detects and skips black frames to pick the best frame for video thumbnails.

## Requirements

- Docker, **or**
- Go 1.25+, ffmpeg/ffprobe, and libvips (for `--engine vips`)

## Docker

### Build

```bash
docker build -t thumbnail-generation .
```

### Run

```bash
# Single URL (output saved to ./thumbnails/thumb.jpg)
docker run --rm -v $(pwd)/thumbnails:/app/thumbnails thumbnail-generation \
  https://example.com/video.mp4

# Multiple URLs (output saved to ./thumbnails/thumb_00.jpg, thumb_01.jpg, ...)
docker run --rm -v $(pwd)/thumbnails:/app/thumbnails thumbnail-generation \
  https://example.com/video.mp4 \
  https://example.com/image.jpg

# Use vips engine for images (faster, lower RAM)
docker run --rm -v $(pwd)/thumbnails:/app/thumbnails thumbnail-generation \
  --engine vips https://example.com/image.jpg

# Run with multiple concurrent workers
docker run --rm -v $(pwd)/thumbnails:/app/thumbnails thumbnail-generation \
  --total-worker 4 \
  https://example.com/a.mp4 \
  https://example.com/b.mp4
```

## Local

### Build

```bash
go build -o thumbnail-generation .
```

### Run

```bash
./thumbnail-generation [flags] [url...]
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `--engine` | `ffmpeg` | Image thumbnail engine: `ffmpeg` or `vips`. Videos always use ffmpeg. |
| `--total-worker` | `1` | Number of concurrent workers. |

## Output

Thumbnails are written to the `./thumbnails/` directory as JPEG files:

- Single URL → `thumbnails/thumb.jpg`
- Multiple URLs → `thumbnails/thumb_00.jpg`, `thumbnails/thumb_01.jpg`, ...

Each job prints a result summary including engine used, resolution, seek method, wall time, CPU usage, peak RAM, and network bytes downloaded.
