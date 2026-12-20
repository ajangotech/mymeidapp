<?php

namespace App\Services;

use App\Models\KycProfile;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Http;
use Smalot\PdfParser\Parser;

class NinSlipVerificationService
{
    /**
     * Extracts locally first, then optionally asks the configured authenticity service.
     */
    public function verify(UploadedFile $file, KycProfile $profile): array
    {
        $bytes = file_get_contents($file->getPathname());
        if ($bytes === false) {
            throw new \RuntimeException('Uploaded PDF could not be read.');
        }

        try {
            $pdf = (new Parser())->parseContent($bytes);
            $text = $pdf->getText();
            $details = $pdf->getDetails();
            $pageCount = count($pdf->getPages());
        } catch (\Throwable $exception) {
            report($exception);
            return ['text_matches' => false, 'reason' => 'The PDF could not be read. Upload a valid NIN slip PDF.'];
        }

        $expectedName = trim(implode(' ', array_filter([
            $profile->first_name,
            $profile->middle_name,
            $profile->last_name,
        ])));
        $textMatches = $this->matches($text, $expectedName, (string) $profile->nin);
        $metadata = $this->metadataSignals($details, $file->getClientOriginalName(), $file->getSize(), $pageCount);
        $providerResult = null;

        if (filled(config('services.document_analysis.url')) && filled(config('services.document_analysis.token'))) {
            try {
                $response = Http::acceptJson()
                    ->withToken(config('services.document_analysis.token'))
                    ->timeout(45)
                    ->attach('document', $bytes, $file->getClientOriginalName(), ['Content-Type' => 'application/pdf'])
                    ->post(config('services.document_analysis.url'), [
                        'expected_name' => $expectedName,
                        'expected_nin' => $profile->nin,
                        'local_text_matches' => $textMatches,
                        'metadata_signals' => json_encode($metadata),
                    ]);
            } catch (ConnectionException $exception) {
                throw new \RuntimeException('Document analysis provider connection failed.', previous: $exception);
            }

            if (!$response->successful()) {
                throw new RequestException($response);
            }

            $providerResult = $response->json();
            if (!is_array($providerResult)
                || !is_bool($providerResult['ai_generated'] ?? null)
                || !is_numeric($providerResult['confidence'] ?? null)
                || (float) $providerResult['confidence'] < 0
                || (float) $providerResult['confidence'] > 100) {
                throw new \UnexpectedValueException('Document analysis provider returned an invalid result.');
            }

            $providerTextMatches = $this->matches(
                trim((string) ($providerResult['extracted_name'] ?? '')),
                $expectedName,
                (string) ($providerResult['extracted_nin'] ?? ''),
                (string) $profile->nin,
            );
            $textMatches = $textMatches || $providerTextMatches;
        }

        if (!$textMatches) {
            return [
                'text_matches' => false,
                'metadata' => $metadata,
                'reason' => 'The slip text does not match your verified NIN name and number.',
            ];
        }

        if (!$providerResult) {
            return [
                'text_matches' => true,
                'ai_status' => 'review',
                'metadata' => $metadata,
                'reason' => 'Document contents match, but authenticity needs manual review.',
            ];
        }

        if ($providerResult['ai_generated']) {
            return [
                'text_matches' => true,
                'ai_status' => 'flagged',
                'ai_score' => (float) $providerResult['confidence'],
                'metadata' => $metadata,
                'reason' => 'The authenticity check flagged this document for review.',
            ];
        }

        $confidence = (float) $providerResult['confidence'];
        $aiStatus = $confidence >= (float) config('services.document_analysis.confidence_threshold')
            ? 'clear'
            : 'review';

        return [
            'text_matches' => true,
            'ai_status' => $aiStatus,
            'ai_score' => $confidence,
            'metadata' => $metadata,
            'reason' => $aiStatus === 'clear' ? null : 'Document authenticity confidence is too low for automatic approval.',
        ];
    }

    private function matches(string $text, string $expectedName, string $expectedNin, ?string $providedNin = null): bool
    {
        $normalizedText = strtolower((string) preg_replace('/[^a-z0-9]/i', '', $text));
        $normalizedName = strtolower((string) preg_replace('/[^a-z0-9]/i', '', $expectedName));
        $expectedNinDigits = preg_replace('/\D/', '', $expectedNin);
        $providedNinDigits = preg_replace('/\D/', '', (string) $providedNin);
        $nameMatches = $normalizedName !== '' && str_contains($normalizedText, $normalizedName);
        $ninMatches = $expectedNinDigits !== '' && str_contains(preg_replace('/\D/', '', $text), $expectedNinDigits);
        if ($providedNin !== null) {
            $ninMatches = $ninMatches || ($expectedNinDigits !== '' && $providedNinDigits === $expectedNinDigits);
        }

        return $nameMatches && $ninMatches;
    }

    private function metadataSignals(array $details, string $filename, int $size, int $pageCount): array
    {
        $metadata = [];
        foreach (['Title', 'Author', 'Creator', 'Producer', 'CreationDate', 'ModDate'] as $key) {
            if (isset($details[$key]) && is_scalar($details[$key])) {
                $metadata[strtolower($key)] = mb_substr((string) $details[$key], 0, 160);
            }
        }

        $creator = strtolower(($metadata['creator'] ?? '') . ' ' . ($metadata['producer'] ?? ''));
        $flags = [];
        if (preg_match('/chatgpt|openai|midjourney|stable.?diffusion|generative.?ai/', $creator)) {
            $flags[] = 'ai_tool_metadata';
        }
        if (!$metadata) {
            $flags[] = 'missing_pdf_metadata';
        }
        if ($size < 1024) {
            $flags[] = 'unusually_small_file';
        }
        if ($pageCount < 1 || $pageCount > 10) {
            $flags[] = 'unexpected_page_count';
        }

        return [
            'metadata' => $metadata,
            'flags' => $flags,
            'original_filename' => mb_substr($filename, 0, 160),
            'size_bytes' => $size,
            'page_count' => $pageCount,
        ];
    }
}
