import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { toast } from 'sonner';
import { I18nProvider } from '@/i18n';
import { PlaygroundPage } from '@/pages/playground-page';

describe('T5-C2-05: PlaygroundPage non-object JSON payload guard', () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.includes('/api/v1/admin/products')) {
        return new Response(
          JSON.stringify({
            success: true,
            data: [{ id: 'p-1', slug: 'demo-app', name: 'Demo App' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ keys: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('rejects null, numbers, booleans, strings, and arrays with toast.error and zero uncaught TypeError', async () => {
    const toastErrSpy = vi.spyOn(toast, 'error').mockImplementation(() => '');

    render(
      <I18nProvider>
        <PlaygroundPage />
      </I18nProvider>,
    );

    const textarea = await screen.findByLabelText(/json request body/i);
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalled();
    });

    const sendBtn = screen.getByRole('button', { name: /send/i });
    const postCallsBefore = fetchMock.mock.calls.filter(
      ([u, init]) => String(u).includes('/api/v1/client/') || init?.method === 'POST',
    ).length;

    for (const nonObjectJson of ['null', '123', 'true', '"hello"', '[1, 2]', '{invalid']) {
      toastErrSpy.mockClear();
      fireEvent.change(textarea, { target: { value: nonObjectJson } });
      fireEvent.click(sendBtn);

      await waitFor(() => {
        expect(toastErrSpy).toHaveBeenCalledTimes(1);
      });
    }

    const postCallsAfter = fetchMock.mock.calls.filter(
      ([u, init]) => String(u).includes('/api/v1/client/') || init?.method === 'POST',
    ).length;
    expect(postCallsAfter).toBe(postCallsBefore);

    // Fresh Nonce button also recovers cleanly from non-object JSON without crashing
    const freshNonceBtn = screen.getByRole('button', { name: /fresh nonce/i });
    fireEvent.change(textarea, { target: { value: 'null' } });
    fireEvent.click(freshNonceBtn);
    const recovered = JSON.parse((textarea as HTMLTextAreaElement).value) as unknown;
    expect(recovered && typeof recovered === 'object' && !Array.isArray(recovered)).toBe(true);
  });
});
