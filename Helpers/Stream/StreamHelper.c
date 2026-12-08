// SPDX-License-Identifier: LGPL-3.0-or-later
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/intreadwrite.h>
#include <libavutil/time.h>
#include <libswscale/swscale.h>

enum { bad_request = 2, connection_error = 3, authentication_error = 4,
       video_error = 5, max_width = 1920, max_height = 1080 };

static int read_line(char *buffer, size_t capacity)
{
    if (!fgets(buffer, (int)capacity, stdin))
        return 0;
    size_t length = strlen(buffer);
    if (!length || buffer[length - 1] != '\n')
        return 0;
    buffer[length - 1] = '\0';
    return 1;
}

static int interrupt(void *opaque)
{
    return av_gettime_relative() >= *(const int64_t *)opaque;
}

struct video_output {
    struct SwsContext *converter;
    uint8_t *pixels;
    int64_t last_frame;
    int64_t deadline;
};

static int write_frame(struct video_output *output, const AVFrame *frame)
{
    int64_t now = av_gettime_relative();
    output->deadline = now + 12000000;
    if (now - output->last_frame < 1000000 / 20)
        return 0;
    if (frame->width < 1 || frame->height < 1)
        return video_error;

    double scale = FFMIN(1.0, FFMIN((double)max_width / frame->width, (double)max_height / frame->height));
    int width = FFMAX(1, (int)(frame->width * scale));
    int height = FFMAX(1, (int)(frame->height * scale));
    output->converter = sws_getCachedContext(output->converter, frame->width, frame->height,
                                             frame->format, width, height, AV_PIX_FMT_BGRA,
                                             SWS_BILINEAR, NULL, NULL, NULL);
    if (!output->converter)
        return video_error;

    uint8_t *planes[4] = { output->pixels };
    int strides[4] = { width * 4 };
    if (sws_scale(output->converter, (const uint8_t *const *)frame->data, frame->linesize,
                  0, frame->height, planes, strides) != height)
        return video_error;

    uint8_t header[8];
    AV_WB32(header, width);
    AV_WB32(header + 4, height);
    size_t count = (size_t)strides[0] * height;
    if (fwrite(header, 1, sizeof(header), stdout) != sizeof(header) ||
        fwrite(output->pixels, 1, count, stdout) != count || fflush(stdout) == EOF)
        return 1;
    output->last_frame = now;
    return 0;
}

static int play(const char *url, const char *certificate, const char *name)
{
    struct video_output output = { .deadline = av_gettime_relative() + 15000000 };
    AVFormatContext *input = avformat_alloc_context();
    AVCodecContext *decoder = NULL;
    AVPacket *packet = NULL;
    AVFrame *frame = NULL;
    AVDictionary *options = NULL;
    int result = connection_error;
    if (!input)
        goto done;
    input->interrupt_callback = (AVIOInterruptCB){ interrupt, &output.deadline };
    input->probesize = 512 * 1024;
    input->max_analyze_duration = 2000000;
    input->max_streams = 16;
    av_dict_set(&options, "rtsp_transport", "tcp", 0);
    av_dict_set(&options, "allowed_media_types", "video", 0);
    av_dict_set(&options, "protocol_whitelist", "tcp,tls,rtp", 0);
    av_dict_set(&options, "timeout", "8000000", 0);
    if (*certificate) {
        av_dict_set(&options, "tls_verify", "1", 0);
        av_dict_set(&options, "ca_file", certificate, 0);
        if (*name)
            av_dict_set(&options, "verifyhost", name, 0);
    }
    int error = avformat_open_input(&input, url, av_find_input_format("rtsp"), &options);
    if (error == AVERROR_HTTP_UNAUTHORIZED) {
        result = authentication_error;
        goto done;
    }
    if (error < 0)
        goto done;

    result = video_error;
    if (avformat_find_stream_info(input, NULL) < 0)
        goto done;
    const AVCodec *codec = NULL;
    int track = av_find_best_stream(input, AVMEDIA_TYPE_VIDEO, -1, -1, &codec, 0);
    if (track < 0)
        goto done;
    decoder = avcodec_alloc_context3(codec);
    packet = av_packet_alloc();
    frame = av_frame_alloc();
    output.pixels = av_malloc((size_t)max_width * max_height * 4 + AV_INPUT_BUFFER_PADDING_SIZE);
    if (!decoder || !packet || !frame || !output.pixels ||
        avcodec_parameters_to_context(decoder, input->streams[track]->codecpar) < 0)
        goto done;
    decoder->max_pixels = 4096LL * 4096;
    decoder->thread_count = 2;
    decoder->thread_type = FF_THREAD_SLICE;
    if (avcodec_open2(decoder, codec, NULL) < 0)
        goto done;

    result = connection_error;
    while (av_read_frame(input, packet) >= 0) {
        int sent = packet->stream_index == track ? avcodec_send_packet(decoder, packet) : AVERROR(EAGAIN);
        av_packet_unref(packet);
        if (sent < 0)
            continue;
        while (avcodec_receive_frame(decoder, frame) >= 0) {
            int status = write_frame(&output, frame);
            av_frame_unref(frame);
            if (status) {
                result = status;
                goto done;
            }
        }
    }

done:
    av_dict_free(&options);
    av_packet_free(&packet);
    av_frame_free(&frame);
    avcodec_free_context(&decoder);
    avformat_close_input(&input);
    sws_freeContext(output.converter);
    av_free(output.pixels);
    return result;
}

int main(void)
{
    char url[2304], certificate[4096], name[254];
    signal(SIGPIPE, SIG_IGN);
    av_log_set_level(AV_LOG_QUIET);
    if (!read_line(url, sizeof(url)) || !read_line(certificate, sizeof(certificate)) ||
        !read_line(name, sizeof(name)))
        return bad_request;
    int secure = strncmp(url, "rtsps://", 8) == 0;
    if ((!secure && strncmp(url, "rtsp://", 7) != 0) ||
        (secure != (certificate[0] != '\0')) || (!secure && *name))
        return bad_request;
    return play(url, certificate, name);
}
