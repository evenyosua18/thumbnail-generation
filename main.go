package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/davidbyttow/govips/v2/vips"
)

// -------------------------------------------------------
// Types
// -------------------------------------------------------

type FFProbeOutput struct {
	Format struct {
		Duration string `json:"duration"`
		Size     string `json:"size"`
	} `json:"format"`
	Streams []struct {
		CodecType string `json:"codec_type"`
		Width     int    `json:"width"`
		Height    int    `json:"height"`
		CodecName string `json:"codec_name"`
	} `json:"streams"`
}

type MediaInfo struct {
	Duration    float64
	Width       int
	Height      int
	CodecName   string
	MediaType   string
	HasMetadata bool
}

type ThumbnailResult struct {
	OutputPath   string
	MediaInfo    MediaInfo
	SeekSeconds  float64
	SeekMethod   string
	Engine       string // "vips" (images only) or "ffmpeg"
	TimeTaken    time.Duration
	PeakRSSKB    int64
	NetworkBytes int64
	ChildCPUUser time.Duration
	ChildCPUSys  time.Duration
	SelfCPUUser  time.Duration
	SelfCPUSys   time.Duration
}

type MemSnapshot struct {
	Label     string
	HeapAlloc uint64
	HeapSys   uint64
	HeapIdle  uint64
	CurrRSSKB int64
}

// Job is a unit of work dispatched to a worker.
type Job struct {
	Index    int
	MediaURL string
	Output   string
}

// WorkerResult holds the outcome of one job, including buffered log output.
type WorkerResult struct {
	Job      Job
	Thumb    *ThumbnailResult
	FileSize int64
	Log      string
	Err      error
}

// -------------------------------------------------------
// Memory snapshots
// -------------------------------------------------------

func takeSnapshot(label string) MemSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return MemSnapshot{
		Label:     label,
		HeapAlloc: m.HeapAlloc,
		HeapSys:   m.HeapSys,
		HeapIdle:  m.HeapIdle,
		CurrRSSKB: getCurrentRSSKB(),
	}
}

func printSnapshot(w io.Writer, s MemSnapshot) {
	fmt.Fprintf(w, "  %-30s heapAlloc=%-8s heapSys=%-8s RSS=%-8s\n",
		"["+s.Label+"]",
		fmt.Sprintf("%.1fMB", float64(s.HeapAlloc)/1024/1024),
		fmt.Sprintf("%.1fMB", float64(s.HeapSys)/1024/1024),
		fmt.Sprintf("%.1fMB", float64(s.CurrRSSKB)/1024),
	)
}

func printSnapshotDiff(w io.Writer, before, after MemSnapshot) {
	heapDiff := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	rssDiff := after.CurrRSSKB - before.CurrRSSKB

	sign := func(v int64) string {
		if v >= 0 {
			return fmt.Sprintf("+%.1fMB", float64(v)/1024/1024)
		}
		return fmt.Sprintf("%.1fMB", float64(v)/1024/1024)
	}

	fmt.Fprintf(w, "  %-30s heapDiff=%-10s rssDiff=%s\n",
		"[delta: "+before.Label+" → "+after.Label+"]",
		sign(heapDiff),
		sign(rssDiff*1024),
	)
}

// -------------------------------------------------------
// CPU helpers
// -------------------------------------------------------

func timevalToDuration(tv syscall.Timeval) time.Duration {
	return time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond
}

func getSelfCPU() (user, sys time.Duration) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0
	}
	return timevalToDuration(ru.Utime), timevalToDuration(ru.Stime)
}

// getChildrenCPU returns cumulative CPU used by all waited child processes.
func getChildrenCPU() (user, sys time.Duration) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru); err != nil {
		return 0, 0
	}
	return timevalToDuration(ru.Utime), timevalToDuration(ru.Stime)
}

// -------------------------------------------------------
// Network & RAM helpers
// -------------------------------------------------------

func getNetworkRXBytes(iface string) (int64, error) {
	if runtime.GOOS == "darwin" {
		return getNetworkRXBytesDarwin(iface)
	}
	return getNetworkRXBytesLinux(iface)
}

func getNetworkRXBytesLinux(iface string) (int64, error) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, iface+":") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(line, iface+":"))
		if len(fields) == 0 {
			break
		}
		return strconv.ParseInt(fields[0], 10, 64)
	}
	return 0, fmt.Errorf("interface %s not found", iface)
}

// getNetworkRXBytesDarwin parses `netstat -ib` output.
// The link-level row (contains "<Link#") carries raw cumulative byte counters.
// Columns: Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
func getNetworkRXBytesDarwin(iface string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "netstat", "-ib", "-I", iface).Output()
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.Contains(line, "<Link#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		return strconv.ParseInt(fields[6], 10, 64)
	}
	return 0, fmt.Errorf("interface %s not found in netstat output", iface)
}

func detectInterface() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "eth0"
	}
	for _, i := range ifaces {
		if i.Flags&net.FlagUp != 0 &&
			i.Flags&net.FlagLoopback == 0 &&
			!strings.HasPrefix(i.Name, "docker") &&
			!strings.HasPrefix(i.Name, "br-") {
			return i.Name
		}
	}
	return "eth0"
}

// getPeakRSSKB uses getrusage(RUSAGE_SELF) which is cross-platform.
// macOS reports Maxrss in bytes; Linux reports in KB.
func getPeakRSSKB() int64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss) / 1024
	}
	return int64(ru.Maxrss)
}

// getCurrentRSSKB returns the current (not peak) RSS via `ps`, which works on
// both macOS and Linux and always reports in KB.
func getCurrentRSSKB() int64 {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-o", "rss=", "-p", strconv.Itoa(os.Getpid())).Output()
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	return v
}

// -------------------------------------------------------
// Media inspection
// -------------------------------------------------------

// imageCodecs lists codecs whose container is a single still image.
// Animated GIF is handled separately below.
var imageCodecs = map[string]bool{
	"mjpeg": true, "png": true, "webp": true,
	"bmp": true, "tiff": true,
	"heic": true, "hevc": true,
	"jpeg2000": true, "jpeg2k": true,
}

func inspectMedia(ctx context.Context, w io.Writer, mediaURL string) (*MediaInfo, error) {
	info := &MediaInfo{}

	cmd := exec.CommandContext(ctx,
		"ffprobe",
		"-v", "error",
		"-show_entries", "format=duration,size,format_name:stream=codec_type,width,height,codec_name",
		"-of", "json",
		mediaURL,
	)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ffprobe could not read file: %w", err)
	}

	var probe struct {
		Format struct {
			Duration   string `json:"duration"`
			FormatName string `json:"format_name"`
		} `json:"format"`
		Streams []struct {
			CodecType string `json:"codec_type"`
			Width     int    `json:"width"`
			Height    int    `json:"height"`
			CodecName string `json:"codec_name"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(out, &probe); err != nil {
		return nil, fmt.Errorf("failed to parse ffprobe output: %w", err)
	}

	// Take the first video stream only — later streams (e.g. cover art) are secondary.
	for _, s := range probe.Streams {
		if s.CodecType == "video" {
			info.Width = s.Width
			info.Height = s.Height
			info.CodecName = s.CodecName
			break
		}
	}

	if info.CodecName == "" {
		return nil, fmt.Errorf("no video or image stream found")
	}

	isStaticImage := imageCodecs[info.CodecName]

	// AVIF uses AV1 codec but is a still image container.
	if info.CodecName == "av1" &&
		(strings.Contains(probe.Format.FormatName, "avif") ||
			strings.Contains(probe.Format.FormatName, "image2")) {
		isStaticImage = true
	}

	// Animated GIF has duration > 0 — route through video path to enable frame seek.
	if info.CodecName == "gif" {
		if probe.Format.Duration != "" && probe.Format.Duration != "N/A" {
			d, _ := strconv.ParseFloat(strings.TrimSpace(probe.Format.Duration), 64)
			isStaticImage = d == 0
		} else {
			isStaticImage = true
		}
	}

	if isStaticImage {
		info.MediaType = "image"
	} else {
		info.MediaType = "video"
	}

	if probe.Format.Duration != "" && probe.Format.Duration != "N/A" {
		d, err := strconv.ParseFloat(strings.TrimSpace(probe.Format.Duration), 64)
		if err == nil && d > 0 {
			info.Duration = d
			info.HasMetadata = true
		}
	}

	if info.Width == 0 || info.Height == 0 {
		fmt.Fprintln(w, "  [inspect] resolution missing — probing via decode...")
		ww, h, err := probeResolutionByDecode(ctx, mediaURL)
		if err != nil {
			info.Width = 1280
			info.Height = 720
		} else {
			info.Width = ww
			info.Height = h
		}
	}

	if info.MediaType == "video" && info.Duration == 0 {
		fmt.Fprintln(w, "  [inspect] duration missing — probing via decode...")
		d, err := probeDurationByDecode(ctx, mediaURL)
		if err != nil {
			// Full-scan fallback is intentionally omitted: it decodes the entire
			// remote file which is too expensive.
			info.Duration = 10.0
			info.HasMetadata = false
		} else {
			info.Duration = d
			info.HasMetadata = false
		}
	}

	return info, nil
}

func probeResolutionByDecode(ctx context.Context, mediaURL string) (int, int, error) {
	cmd := exec.CommandContext(ctx,
		"ffprobe",
		"-v", "error",
		"-select_streams", "v:0",
		"-show_entries", "stream=width,height",
		"-of", "csv=p=0",
		"-frames:v", "1",
		mediaURL,
	)
	out, err := cmd.Output()
	if err != nil {
		return 0, 0, err
	}
	parts := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("unexpected output")
	}
	wi, _ := strconv.Atoi(strings.TrimSpace(parts[0]))
	h, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
	return wi, h, nil
}

func probeDurationByDecode(ctx context.Context, mediaURL string) (float64, error) {
	cmd := exec.CommandContext(ctx,
		"ffprobe",
		"-v", "error",
		"-select_streams", "v:0",
		"-show_entries", "stream=nb_frames,r_frame_rate",
		"-of", "json",
		mediaURL,
	)
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}

	var result struct {
		Streams []struct {
			NbFrames   string `json:"nb_frames"`
			RFrameRate string `json:"r_frame_rate"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(out, &result); err != nil || len(result.Streams) == 0 {
		return 0, fmt.Errorf("could not parse frame data")
	}

	fps, err := parseFrameRate(result.Streams[0].RFrameRate)
	if err != nil || fps == 0 {
		return 0, fmt.Errorf("invalid fps")
	}
	frames, err := strconv.ParseFloat(result.Streams[0].NbFrames, 64)
	if err != nil || frames == 0 {
		return 0, fmt.Errorf("nb_frames unavailable")
	}
	return frames / fps, nil
}

func parseFrameRate(r string) (float64, error) {
	parts := strings.Split(r, "/")
	if len(parts) != 2 {
		return 0, fmt.Errorf("bad format: %s", r)
	}
	num, _ := strconv.ParseFloat(parts[0], 64)
	den, _ := strconv.ParseFloat(parts[1], 64)
	if den == 0 {
		return 0, fmt.Errorf("zero denominator")
	}
	return num / den, nil
}

// -------------------------------------------------------
// Smart seek
// -------------------------------------------------------

func findFirstGoodFrame(ctx context.Context, w io.Writer, mediaURL string, duration float64) (float64, error) {
	scanDuration := 30.0
	if duration < 30 {
		scanDuration = duration * 0.5
	}

	fmt.Fprintf(w, "  [smart seek] scanning first %.1fs for black frames...\n", scanDuration)

	cmd := exec.CommandContext(ctx,
		"ffmpeg",
		"-i", mediaURL,
		"-vf", "blackdetect=d=0.05:pix_th=0.10",
		"-an",
		"-t", fmt.Sprintf("%.1f", scanDuration),
		"-f", "null", "-",
	)

	combined, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(combined), "black_start") &&
		!strings.Contains(string(combined), "frame=") {
		return 0, fmt.Errorf("blackdetect failed: %w", err)
	}

	lastBlackEnd := 0.0
	found := false

	for line := range strings.SplitSeq(string(combined), "\n") {
		if !strings.Contains(line, "black_end:") {
			continue
		}
		parts := strings.Split(line, "black_end:")
		if len(parts) < 2 {
			continue
		}
		valStr := strings.Fields(parts[1])
		if len(valStr) == 0 {
			continue
		}
		t, err := strconv.ParseFloat(valStr[0], 64)
		if err != nil {
			continue
		}
		if t > lastBlackEnd {
			lastBlackEnd = t
			found = true
		}
	}

	if !found {
		return 0, fmt.Errorf("no black frames detected")
	}

	goodFrame := lastBlackEnd + 0.5
	if goodFrame > duration*0.5 {
		return 0, fmt.Errorf("smart seek too far (%.2fs > 50%%)", goodFrame)
	}

	fmt.Fprintf(w, "  [smart seek] last black ends at %.3fs → seeking to %.3fs\n",
		lastBlackEnd, goodFrame)

	return goodFrame, nil
}

func getBestSeekTime(ctx context.Context, w io.Writer, mediaURL string, info *MediaInfo) (float64, string) {
	if info.MediaType == "image" {
		return 0, "image_no_seek"
	}
	if info.Duration == 0 {
		return 0, "no_duration_frame0"
	}
	seekTime, err := findFirstGoodFrame(ctx, w, mediaURL, info.Duration)
	if err != nil {
		fallback := info.Duration * 0.10
		fmt.Fprintf(w, "  [smart seek] fallback: %v → %.3fs (10%%)\n", err, fallback)
		return fallback, "fallback_10pct"
	}
	return seekTime, "smart"
}

// -------------------------------------------------------
// Image thumbnail — vips engine
// -------------------------------------------------------

// generateImageVips downloads the image and uses libvips in-process.
// vips uses shrink-on-load so it only decodes the pixels needed for the output size —
// much lower RAM and CPU than ffmpeg for images.
func generateImageVips(ctx context.Context, w io.Writer, mediaURL, outputPath string) error {
	fmt.Fprintln(w, "  [vips] downloading image...")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mediaURL, nil)
	if err != nil {
		return fmt.Errorf("vips: build request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("vips: download: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("vips: read body: %w", err)
	}
	fmt.Fprintf(w, "  [vips] downloaded %d bytes, generating thumbnail...\n", len(data))

	// NewThumbnailFromBuffer uses shrink-on-load: the decoder reads only the
	// fraction of pixels needed to produce the target width. Far cheaper than
	// decoding full resolution and then scaling.
	// height=99999 means no height cap — only width is constrained.
	// InterestingAttention uses saliency detection to pick the best crop centre.
	ref, err := vips.NewThumbnailFromBuffer(data, 320, 99999, vips.InterestingAttention)
	if err != nil {
		return fmt.Errorf("vips: thumbnail: %w", err)
	}
	defer ref.Close()

	ep := vips.NewJpegExportParams()
	ep.Quality = 85
	ep.StripMetadata = true
	jpegBytes, _, err := ref.ExportJpeg(ep)
	if err != nil {
		return fmt.Errorf("vips: export: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("vips: mkdir: %w", err)
	}
	if err := os.WriteFile(outputPath, jpegBytes, 0644); err != nil {
		return fmt.Errorf("vips: write: %w", err)
	}

	fmt.Fprintf(w, "  [vips] wrote %d bytes → %s\n", len(jpegBytes), outputPath)
	return nil
}

// -------------------------------------------------------
// Core thumbnail generator
// -------------------------------------------------------

// generateThumbnail orchestrates inspection, seek, and thumbnail extraction.
// engine controls which backend handles still images: "vips" or "ffmpeg".
// Videos always use ffmpeg regardless of engine.
func generateThumbnail(ctx context.Context, w io.Writer, mediaURL, outputPath, engine string) (*ThumbnailResult, error) {
	iface := detectInterface()

	rxBefore, _ := getNetworkRXBytes(iface)
	selfUserBefore, selfSysBefore := getSelfCPU()
	childUserBefore, childSysBefore := getChildrenCPU()

	snap1 := takeSnapshot("before")
	printSnapshot(w, snap1)

	// 1. Inspect media (always ffprobe — gives us type/codec/resolution)
	fmt.Fprintln(w, "  [inspect] analysing media...")
	info, err := inspectMedia(ctx, w, mediaURL)
	if err != nil {
		return nil, fmt.Errorf("media inspection failed: %w", err)
	}
	fmt.Fprintf(w, "  [inspect] type=%s codec=%s resolution=%dx%d duration=%.2fs hasMetadata=%v\n",
		info.MediaType, info.CodecName, info.Width, info.Height,
		info.Duration, info.HasMetadata)

	snap2 := takeSnapshot("after inspect")
	printSnapshot(w, snap2)
	printSnapshotDiff(w, snap1, snap2)

	// 2. Smart seek (videos only)
	seekSeconds, seekMethod := getBestSeekTime(ctx, w, mediaURL, info)
	seekStr := fmt.Sprintf("%.3f", seekSeconds)

	// 3. Ensure output dir (ffmpeg path only — vips creates it internally)
	if engine == "ffmpeg" || info.MediaType == "video" {
		if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
			return nil, fmt.Errorf("failed to create output dir: %w", err)
		}
	}

	// Determine which engine label to use in snapshots.
	activeEngine := engine
	if info.MediaType == "video" {
		activeEngine = "ffmpeg" // videos always use ffmpeg
	}

	// 4. Timer + snapshot before extraction
	runtime.GC()
	start := time.Now()

	snap3 := takeSnapshot("before " + activeEngine)
	printSnapshot(w, snap3)

	// 5. Extract thumbnail
	switch {
	case info.MediaType == "image" && engine == "vips":
		// vips: in-process, shrink-on-load, no subprocess
		fmt.Fprintln(w, "  [vips] processing image...")
		if err := generateImageVips(ctx, w, mediaURL, outputPath); err != nil {
			return nil, err
		}

	case info.MediaType == "image":
		// ffmpeg image path
		fmt.Fprintln(w, "  [ffmpeg] processing image...")
		args := []string{
			"-i", mediaURL,
			"-vf", "scale=320:-2",
			"-vframes", "1",
			"-an",
			"-update", "1",
			"-q:v", "2",
			"-y", outputPath,
		}
		cmd := exec.CommandContext(ctx, "ffmpeg", args...)
		cmd.Stderr = w
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("ffmpeg failed: %w", err)
		}

	default:
		// ffmpeg video path — thumbnail filter picks the best frame in a 300-frame window
		fmt.Fprintf(w, "  [ffmpeg] extracting best frame near %.3fs (thumbnail filter, 300-frame window)...\n", seekSeconds)
		args := []string{
			"-ss", seekStr,
			"-i", mediaURL,
			"-vf", "thumbnail=300,scale=320:-2",
			"-vframes", "1",
			"-an",
			"-update", "1",
			"-q:v", "2",
			"-y", outputPath,
		}
		cmd := exec.CommandContext(ctx, "ffmpeg", args...)
		cmd.Stderr = w
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("ffmpeg failed: %w", err)
		}
	}

	elapsed := time.Since(start)
	rxAfter, _ := getNetworkRXBytes(iface)
	selfUserAfter, selfSysAfter := getSelfCPU()
	childUserAfter, childSysAfter := getChildrenCPU()

	snap4 := takeSnapshot("after " + activeEngine + " (no GC)")
	printSnapshot(w, snap4)
	printSnapshotDiff(w, snap3, snap4)

	runtime.GC()
	snap5 := takeSnapshot("after GC")
	printSnapshot(w, snap5)
	printSnapshotDiff(w, snap4, snap5)

	debug.FreeOSMemory()
	snap6 := takeSnapshot("after FreeOSMemory")
	printSnapshot(w, snap6)
	printSnapshotDiff(w, snap5, snap6)

	fmt.Fprintf(w, "\n  Current RSS now : %.1f MB\n", float64(getCurrentRSSKB())/1024)

	return &ThumbnailResult{
		OutputPath:   outputPath,
		MediaInfo:    *info,
		SeekSeconds:  seekSeconds,
		SeekMethod:   seekMethod,
		Engine:       activeEngine,
		TimeTaken:    elapsed,
		PeakRSSKB:    getPeakRSSKB(),
		NetworkBytes: rxAfter - rxBefore,
		ChildCPUUser: childUserAfter - childUserBefore,
		ChildCPUSys:  childSysAfter - childSysBefore,
		SelfCPUUser:  selfUserAfter - selfUserBefore,
		SelfCPUSys:   selfSysAfter - selfSysBefore,
	}, nil
}

// -------------------------------------------------------
// Worker pool
// -------------------------------------------------------

func runWorker(ctx context.Context, engine string, jobs <-chan Job, results chan<- WorkerResult, wg *sync.WaitGroup) {
	defer wg.Done()
	for job := range jobs {
		var buf bytes.Buffer

		var fileSize int64
		sizeCmd := exec.CommandContext(ctx,
			"ffprobe", "-v", "error",
			"-show_entries", "format=size",
			"-of", "default=noprint_wrappers=1:nokey=1",
			job.MediaURL,
		)
		if out, err := sizeCmd.Output(); err == nil {
			fileSize, _ = strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		}

		thumb, err := generateThumbnail(ctx, &buf, job.MediaURL, job.Output, engine)
		results <- WorkerResult{
			Job:      job,
			Thumb:    thumb,
			FileSize: fileSize,
			Log:      buf.String(),
			Err:      err,
		}
	}
}

// -------------------------------------------------------
// Printers
// -------------------------------------------------------

func printResult(r *ThumbnailResult, fileSizeBytes int64) {
	networkMB := float64(r.NetworkBytes) / 1024 / 1024
	fileMB := float64(fileSizeBytes) / 1024 / 1024
	peakMB := float64(r.PeakRSSKB) / 1024

	var pct float64
	if fileSizeBytes > 0 {
		pct = float64(r.NetworkBytes) / float64(fileSizeBytes) * 100
	}

	metaStatus := "yes"
	if !r.MediaInfo.HasMetadata {
		metaStatus = "no (recovered)"
	}

	totalChildCPU := r.ChildCPUUser + r.ChildCPUSys
	totalSelfCPU := r.SelfCPUUser + r.SelfCPUSys

	fmt.Printf("\n┌─────────────────────────────────────────\n")
	fmt.Printf("│ THUMBNAIL RESULT\n")
	fmt.Printf("├─────────────────────────────────────────\n")
	fmt.Printf("│ Engine            : %s\n", r.Engine)
	fmt.Printf("│ Media type        : %s\n", r.MediaInfo.MediaType)
	fmt.Printf("│ Codec             : %s\n", r.MediaInfo.CodecName)
	fmt.Printf("│ Resolution        : %dx%d\n", r.MediaInfo.Width, r.MediaInfo.Height)
	fmt.Printf("│ Duration          : %.2f s\n", r.MediaInfo.Duration)
	fmt.Printf("│ Has metadata      : %s\n", metaStatus)
	fmt.Printf("│ Seek method       : %s\n", r.SeekMethod)
	fmt.Printf("│ Seeked to         : %.3f s\n", r.SeekSeconds)
	fmt.Printf("│ Wall time         : %v\n", r.TimeTaken)
	fmt.Printf("├─────────────────────────────────────────\n")
	fmt.Printf("│ CPU (children)    : user=%-10v sys=%-10v total=%v\n",
		r.ChildCPUUser.Round(time.Millisecond),
		r.ChildCPUSys.Round(time.Millisecond),
		totalChildCPU.Round(time.Millisecond))
	fmt.Printf("│ CPU (self/Go)     : user=%-10v sys=%-10v total=%v\n",
		r.SelfCPUUser.Round(time.Millisecond),
		r.SelfCPUSys.Round(time.Millisecond),
		totalSelfCPU.Round(time.Millisecond))
	fmt.Printf("├─────────────────────────────────────────\n")
	fmt.Printf("│ Peak RAM (VmPeak) : %.1f MB\n", peakMB)
	fmt.Printf("│ Network RX        : %.2f MB\n", networkMB)
	fmt.Printf("│ File size         : %.2f MB\n", fileMB)
	if fileSizeBytes > 0 {
		fmt.Printf("│ %% of file fetched : %.1f%%\n", pct)
	}
	fmt.Printf("│ Output            : %s\n", r.OutputPath)
	fmt.Printf("└─────────────────────────────────────────\n")
}

func printAggregateSummary(results []WorkerResult, totalWorkers int, engine string, elapsed time.Duration) {
	succeeded := 0
	var totalNetwork, peakRAM int64
	var totalChildUser, totalChildSys, totalSelfUser, totalSelfSys time.Duration
	var totalWall time.Duration

	for _, r := range results {
		if r.Err == nil && r.Thumb != nil {
			succeeded++
			totalNetwork += r.Thumb.NetworkBytes
			if r.Thumb.PeakRSSKB > peakRAM {
				peakRAM = r.Thumb.PeakRSSKB
			}
			totalChildUser += r.Thumb.ChildCPUUser
			totalChildSys += r.Thumb.ChildCPUSys
			totalSelfUser += r.Thumb.SelfCPUUser
			totalSelfSys += r.Thumb.SelfCPUSys
			totalWall += r.Thumb.TimeTaken
		}
	}

	total := len(results)
	avgWall := time.Duration(0)
	if succeeded > 0 {
		avgWall = totalWall / time.Duration(succeeded)
	}

	fmt.Printf("\n╔═════════════════════════════════════════\n")
	fmt.Printf("║ AGGREGATE SUMMARY\n")
	fmt.Printf("╠═════════════════════════════════════════\n")
	fmt.Printf("║ Engine            : %s\n", engine)
	fmt.Printf("║ Workers           : %d\n", totalWorkers)
	fmt.Printf("║ Jobs              : %d/%d succeeded\n", succeeded, total)
	fmt.Printf("║ Total wall time   : %v\n", elapsed.Round(time.Millisecond))
	fmt.Printf("║ Avg wall/job      : %v\n", avgWall.Round(time.Millisecond))
	fmt.Printf("║ Child CPU total   : user=%v sys=%v\n",
		totalChildUser.Round(time.Millisecond),
		totalChildSys.Round(time.Millisecond))
	fmt.Printf("║ Self CPU total    : user=%v sys=%v\n",
		totalSelfUser.Round(time.Millisecond),
		totalSelfSys.Round(time.Millisecond))
	fmt.Printf("║ Peak RAM (any job): %.1f MB\n", float64(peakRAM)/1024)
	fmt.Printf("║ Total network RX  : %.2f MB\n", float64(totalNetwork)/1024/1024)
	fmt.Printf("╚═════════════════════════════════════════\n")
}

// -------------------------------------------------------
// Main
// -------------------------------------------------------

func main() {
	totalWorkers := flag.Int("total-worker", 1, "number of concurrent workers")
	engine := flag.String("engine", "ffmpeg", `thumbnail engine for images: "vips" or "ffmpeg" (videos always use ffmpeg)`)
	flag.Parse()

	if *engine != "vips" && *engine != "ffmpeg" {
		fmt.Fprintf(os.Stderr, "invalid --engine %q: must be \"vips\" or \"ffmpeg\"\n", *engine)
		os.Exit(1)
	}

	// vips must be initialised once for the lifetime of the process.
	// ConcurrencyLevel=1 lets the Go worker pool control parallelism;
	// vips itself stays single-threaded per call.
	vips.Startup(&vips.Config{
		ConcurrencyLevel: 1,
	})
	defer vips.Shutdown()

	urls := flag.Args()
	if len(urls) == 0 {
		urls = []string{
			"https://api-staging.bythen.ai/ms/media-upload/v1/platform/asset/upload/2026/04/29/01KQC04GGKV3SY2CYAHG6E9Q5Q",
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	outputFor := func(i int) string {
		if len(urls) == 1 {
			return "./thumbnails/thumb.jpg"
		}
		return fmt.Sprintf("./thumbnails/thumb_%02d.jpg", i)
	}

	fmt.Println("===========================================")
	fmt.Println(" Thumbnail Generator — Smart Seek")
	fmt.Println("===========================================")
	fmt.Printf(" URLs    : %d\n", len(urls))
	fmt.Printf(" Workers : %d\n", *totalWorkers)
	fmt.Printf(" Engine  : %s\n", *engine)
	fmt.Println("===========================================")

	jobs := make(chan Job, len(urls))
	for i, u := range urls {
		jobs <- Job{Index: i, MediaURL: u, Output: outputFor(i)}
	}
	close(jobs)

	results := make(chan WorkerResult, len(urls))
	var wg sync.WaitGroup
	start := time.Now()
	for range *totalWorkers {
		wg.Add(1)
		go runWorker(ctx, *engine, jobs, results, &wg)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	ordered := make([]WorkerResult, len(urls))
	for r := range results {
		ordered[r.Job.Index] = r
	}
	elapsed := time.Since(start)

	for _, r := range ordered {
		fmt.Printf("\n--- Job %d: %s ---\n", r.Job.Index, r.Job.MediaURL)
		fmt.Println("--- Memory timeline ---")
		fmt.Print(r.Log)
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "[job %d] error: %v\n", r.Job.Index, r.Err)
		} else {
			printResult(r.Thumb, r.FileSize)
		}
	}

	printAggregateSummary(ordered, *totalWorkers, *engine, elapsed)
}
