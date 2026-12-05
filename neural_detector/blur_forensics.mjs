import sharp from "sharp";

/**
 * Native C++ libvips (sharp SIMD) Optical Blur, Directional PSF & Restoration Forensic Engine.
 * Works on both portraits and non-face blurry scenes without Python/Java dependencies.
 */
export async function analyzeOpticalBlurAndRestore(imageBuffer) {
  const baseImg = sharp(imageBuffer, { failOn: "none" }).rotate();
  const meta = await baseImg.metadata();
  const origW = meta.width || 0;
  const origH = meta.height || 0;

  if (origW < 48 || origH < 48) {
    return {
      metrics: {
        is_blurry: false,
        blur_intensity: 0,
        blur_classification: "Image too small for blur kernel analysis",
        motion_blur_detected: false,
        motion_anisotropy: 0,
        chroma_residual_std: 0,
        dof_tile_variance: 0,
        deblur_artifact_gain: 1,
        optical_blur_likelihood: 50,
        synthetic_blur_likelihood: 50,
        assessment: "Image resolution below blur analysis threshold.",
      },
      deblurredBuffer: null,
      attentionCropBuffer: null,
    };
  }

  // Resize bounded copy to <= 512px max edge for fast O(N) C++ pixel analysis while keeping raw aspect
  const maxDim = Math.max(origW, origH);
  const scale = Math.min(1, 512 / maxDim);
  const w = Math.max(48, Math.round(origW * scale));
  const h = Math.max(48, Math.round(origH * scale));

  const { data: rawRgb } = await baseImg
    .clone()
    .resize(w, h, { fit: "fill", kernel: "lanczos3" })
    .removeAlpha()
    .raw()
    .toBuffer({ resolveWithObject: true });

  // C++ libvips Wiener-like unsharp optical restoration + contrast normalization
  const deblurredSharp = sharp(imageBuffer, { failOn: "none" })
    .rotate()
    .sharpen({ sigma: 1.55, m1: 0.4, m2: 2.4, x1: 2.0, y2: 10.0, y3: 20.0 })
    .normalise({ lower: 1, upper: 99 });

  const deblurredBuffer = await deblurredSharp
    .clone()
    .jpeg({ quality: 94, chromaSubsampling: "4:4:4" })
    .toBuffer();

  const { data: debRgb } = await deblurredSharp
    .clone()
    .resize(w, h, { fit: "fill", kernel: "lanczos3" })
    .removeAlpha()
    .raw()
    .toBuffer({ resolveWithObject: true });

  // Saliency attention crop via libvips smart crop so blurry distant subjects are resolved at ViT resolution
  const cropDim = Math.max(224, Math.min(origW, origH, 640));
  let attentionCropBuffer = null;
  if (origW > 320 || origH > 320) {
    attentionCropBuffer = await sharp(imageBuffer, { failOn: "none" })
      .rotate()
      .resize(cropDim, cropDim, { fit: "cover", position: sharp.strategy.attention })
      .sharpen({ sigma: 1.1, m1: 0.3, m2: 1.6 })
      .jpeg({ quality: 93, chromaSubsampling: "4:4:4" })
      .toBuffer();
  }

  // Compute luminance & chrominance residual arrays on 512px buffer
  const nPix = w * h;
  const lum = new Float32Array(nPix);
  const debLum = new Float32Array(nPix);
  const rg = new Float32Array(nPix);
  const bg = new Float32Array(nPix);

  for (let i = 0, p = 0; i < nPix; i++, p += 3) {
    const r = rawRgb[p];
    const g = rawRgb[p + 1];
    const b = rawRgb[p + 2];
    lum[i] = 0.299 * r + 0.587 * g + 0.114 * b;
    rg[i] = r - g;
    bg[i] = b - g;

    debLum[i] = 0.299 * debRgb[p] + 0.587 * debRgb[p + 1] + 0.114 * debRgb[p + 2];
  }

  let lapSum = 0;
  let lapSqSum = 0;
  let gxSum = 0;
  let gySum = 0;
  let d45Sum = 0;
  let d135Sum = 0;
  let midCount = 0;
  let rgHpSum = 0;
  let rgHpSq = 0;
  let bgHpSum = 0;
  let bgHpSq = 0;

  let edgeRiseSum = 0;
  let edgeRiseCount = 0;
  let rawBlockJumps = 0;
  let debBlockJumps = 0;
  let blockCount = 0;
  let innerRingSum = 0;
  let debEdgeGainSum = 0;

  // 4x4 spatial tile focus energies for optical Depth-of-Field gradient analysis
  const tileSums = new Float64Array(16);
  const tileCounts = new Int32Array(16);

  for (let y = 2; y < h - 2; y++) {
    const ty = Math.min(3, Math.floor((y * 4) / h));
    for (let x = 2; x < w - 2; x++) {
      const idx = y * w + x;
      const c = lum[idx];
      const gx = Math.abs(lum[idx + 1] - lum[idx - 1]);
      const gy = Math.abs(lum[idx + w] - lum[idx - w]);
      const d45 = Math.abs(lum[idx + w + 1] - lum[idx - w - 1]);
      const d135 = Math.abs(lum[idx + w - 1] - lum[idx - w + 1]);
      const lap = Math.abs(4 * c - lum[idx - 1] - lum[idx + 1] - lum[idx - w] - lum[idx + w]);

      gxSum += gx;
      gySum += gy;
      d45Sum += d45;
      d135Sum += d135;
      lapSum += lap;
      lapSqSum += lap * lap;

      const tx = Math.min(3, Math.floor((x * 4) / w));
      const tIdx = ty * 4 + tx;
      tileSums[tIdx] += lap;
      tileCounts[tIdx] += 1;

      // Strong edge spread estimation (sharp edge = high local gradient vs 2-px span)
      if (gx > 18) {
        const span2 = Math.abs(lum[idx + 2] - lum[idx - 2]) + 1e-3;
        edgeRiseSum += Math.min(6, (span2 / (gx + 1e-3)) * 2.2);
        edgeRiseCount++;
      }

      // Mid-tone chrominance high-pass residual (Bayer sensor variation vs quantized VAE color)
      if (c >= 24 && c <= 232) {
        const rgHp = rg[idx] - 0.25 * (rg[idx - 1] + rg[idx + 1] + rg[idx - w] + rg[idx + w]);
        const bgHp = bg[idx] - 0.25 * (bg[idx - 1] + bg[idx + 1] + bg[idx - w] + bg[idx + w]);
        rgHpSum += rgHp;
        rgHpSq += rgHp * rgHp;
        bgHpSum += bgHp;
        bgHpSq += bgHp * bgHp;
        midCount++;
      }

      // Periodic 8x8 latent/compression boundary harmonics before vs after optical restoration
      const debLap = Math.abs(
        4 * debLum[idx] - debLum[idx - 1] - debLum[idx + 1] - debLum[idx - w] - debLum[idx + w]
      );
      debEdgeGainSum += debLap;
      if (x % 8 === 0 || y % 8 === 0) {
        rawBlockJumps += lap;
        debBlockJumps += debLap;
        blockCount++;
      } else {
        innerRingSum += debLap;
      }
    }
  }

  const samples = Math.max(1, (w - 4) * (h - 4));
  const lapMean = lapSum / samples;
  const lapVar = Math.max(0, lapSqSum / samples - lapMean * lapMean);
  const lapStd = Math.sqrt(lapVar);
  const edgeWidth = edgeRiseCount > 20 ? edgeRiseSum / edgeRiseCount : 3.2;

  const gxMean = gxSum / samples;
  const gyMean = gySum / samples;
  const d45Mean = d45Sum / samples;
  const d135Mean = d135Sum / samples;

  const orthoAniso = Math.abs(gxMean - gyMean) / Math.max(0.4, gxMean + gyMean);
  const diagAniso = Math.abs(d45Mean - d135Mean) / Math.max(0.4, d45Mean + d135Mean);
  const motionAnisotropy = Math.max(orthoAniso, diagAniso);
  const motionBlurDetected = motionAnisotropy >= 0.22 && lapMean < 14.5;

  // Chroma residual dispersion
  let chromaResidualStd = 0;
  if (midCount > 50) {
    const rgM = rgHpSum / midCount;
    const bgM = bgHpSum / midCount;
    const rgStd = Math.sqrt(Math.max(0, rgHpSq / midCount - rgM * rgM));
    const bgStd = Math.sqrt(Math.max(0, bgHpSq / midCount - bgM * bgM));
    chromaResidualStd = 0.5 * (rgStd + bgStd);
  }

  // Spatial DoF variance across 16 tiles
  const tileMeans = [];
  for (let t = 0; t < 16; t++) {
    if (tileCounts[t] > 0) tileMeans.push(tileSums[t] / tileCounts[t]);
  }
  tileMeans.sort((a, b) => a - b);
  const medTile = tileMeans[Math.floor(tileMeans.length / 2)] || 1;
  const meanTile = tileMeans.reduce((a, b) => a + b, 0) / Math.max(1, tileMeans.length);
  let tileVar = 0;
  for (const tm of tileMeans) tileVar += (tm - meanTile) * (tm - meanTile);
  const dofTileVariance = meanTile > 0 ? Math.sqrt(tileVar / Math.max(1, tileMeans.length)) / meanTile : 0;

  // Ratio of 8px periodic boundary gain after Wiener/unsharp deblur vs interior Laplacian gain
  const rawPeriodicity = blockCount > 0 ? rawBlockJumps / blockCount / Math.max(0.4, lapMean) : 1;
  const debMeanLap = debEdgeGainSum / samples;
  const debPeriodicity =
    blockCount > 0 ? debBlockJumps / blockCount / Math.max(0.4, debMeanLap) : 1;
  const deblurArtifactGain = Number((debPeriodicity / Math.max(0.5, rawPeriodicity)).toFixed(2));

  // Combine Laplacian sharpness + edge rise width -> blur_intensity (0=razor sharp, 100=very blurry)
  const rawBlurFromLap = Math.max(0, Math.min(100, ((11.5 - lapMean) / 10.0) * 100));
  const rawBlurFromWidth = Math.max(0, Math.min(100, ((edgeWidth - 2.35) / 2.2) * 100));
  const blurIntensity = Math.round(
    Math.max(0, Math.min(100, 0.68 * rawBlurFromLap + 0.32 * rawBlurFromWidth + (motionBlurDetected ? 12 : 0)))
  );
  const isBlurry = blurIntensity >= 38 || lapMean < 7.2;

  // Separate optical camera blur likelihood vs synthetic/hidden AI blur likelihood
  let opticalScore = 50;
  let syntheticScore = 50;

  if (isBlurry) {
    opticalScore = 48;
    syntheticScore = 36;

    if (motionBlurDetected) {
      opticalScore += 28;
      syntheticScore -= 16;
    }
    if (chromaResidualStd >= 0.72) {
      opticalScore += 18;
      syntheticScore -= 14;
    } else if (chromaResidualStd < 0.36) {
      syntheticScore += 26;
      opticalScore -= 20;
    }

    if (dofTileVariance >= 0.35 && medTile > 1.2) {
      // Natural optical focal plane variation
      opticalScore += 10;
    }
    if (deblurArtifactGain >= 1.16) {
      syntheticScore += 24;
      opticalScore -= 15;
    } else if (deblurArtifactGain <= 1.04) {
      opticalScore += 10;
    }

    // Laplacian kurtosis proxy (lapStd / lapMean): optical bokeh has heavier tails than flat diffusion smear
    const kurtosisProxy = lapStd / Math.max(0.5, lapMean);
    if (kurtosisProxy >= 1.85) {
      opticalScore += 10;
    } else if (kurtosisProxy < 1.35) {
      syntheticScore += 14;
    }
  } else {
    opticalScore = chromaResidualStd >= 0.72 ? 72 : 42;
    syntheticScore = chromaResidualStd < 0.38 ? 68 : 28;
  }

  opticalScore = Math.max(5, Math.min(98, Math.round(opticalScore)));
  syntheticScore = Math.max(5, Math.min(98, Math.round(syntheticScore)));

  let blurClassification = "Low-Blur / Sharp";
  if (isBlurry) {
    if (motionBlurDetected && opticalScore >= syntheticScore) {
      blurClassification = "Camera Motion Blur / Shake";
    } else if (opticalScore >= syntheticScore + 10) {
      blurClassification = "Optical Camera Defocus Blur";
    } else if (syntheticScore >= opticalScore + 10) {
      blurClassification = "Synthetic Blur / Masked AI";
    } else {
      blurClassification = "Ambiguous Soft Focus (Verify via Deblur TTA)";
    }
  }

  const assessmentParts = [
    `blur=${blurIntensity}/100 (lap=${lapMean.toFixed(1)}, edge_w=${edgeWidth.toFixed(2)}px)`,
    `motion_aniso=${motionAnisotropy.toFixed(2)}`,
    `chroma_std=${chromaResidualStd.toFixed(2)}`,
    `deblur_gain=${deblurArtifactGain.toFixed(2)}x`,
  ];

  return {
    metrics: {
      is_blurry: isBlurry,
      blur_intensity: blurIntensity,
      blur_classification: blurClassification,
      motion_blur_detected: motionBlurDetected,
      motion_anisotropy: Number(motionAnisotropy.toFixed(2)),
      chroma_residual_std: Number(chromaResidualStd.toFixed(2)),
      dof_tile_variance: Number(dofTileVariance.toFixed(2)),
      deblur_artifact_gain: deblurArtifactGain,
      optical_blur_likelihood: opticalScore,
      synthetic_blur_likelihood: syntheticScore,
      assessment: `C++ libvips DSP: ${blurClassification} — ${assessmentParts.join(", ")}`,
    },
    deblurredBuffer,
    attentionCropBuffer,
  };
}
