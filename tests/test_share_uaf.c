/* test_share_uaf.c — regression: share-stack coroutine corruption after the
 * previous occupant is co_release()d.
 *
 * Round 1 suspends N coroutines on ONE shared stack (each evicted by the
 * next, so each holds a saved frame). Round 2 resumes each to completion and
 * releases it BEFORE resuming the next — the documented lifecycle.
 *
 * Before the co_swap() restore fix this crashed with SIGSEGV: co_free() clears
 * stack_mem->occupy_co, and the restore condition then skipped the memcpy, so
 * the next coroutine ran on a frame overwritten by other coroutines.
 */
#include "co.h"
#include <stdio.h>

#if defined(__SANITIZE_ADDRESS__)
#define TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TEST_ASAN 1
#endif
#endif

#define N 100

static co_t *g_cos[N];

static void *suspend_worker(void *arg) {
  (void)arg;
  co_yield_ct();
  return NULL;
}

int main(void) {
#ifdef TEST_ASAN
  /* ASAN's fake stack / redzones break the shared-stack layout assumption
   * (see README); the regression only makes sense in a plain build. */
  printf("test_share_uaf: SKIP (ASAN is incompatible with shared stacks)\n");
  return 0;
#else
  co_attr_t at;
  co_attr_init(&at);
  at.share_stack = co_alloc_sharestack(1, 128 * 1024);
  for (int i = 0; i < N; i++) {
    co_create(&g_cos[i], &at, suspend_worker, NULL);
  }
  /* round 1: all suspend (each evicted by the next -> save_buffer saved) */
  for (int i = 0; i < N; i++) {
    co_resume(g_cos[i]);
  }
  /* round 2: resume to completion, release each before resuming the next */
  for (int i = 0; i < N; i++) {
    co_resume(g_cos[i]);
    co_release(g_cos[i]);
  }
  co_free_sharestack(at.share_stack);
  printf("test_share_uaf: PASS\n");
  return 0;
#endif
}
