/* test_basic.c — smoke: create/resume/yield, co_setspecific/co_getspecific,
 * co_cond_signal/wait, and co_free_sharestack coverage.
 */
#include "co.h"
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static int g_failed;
#define CHECK(cond)                                                          \
  do {                                                                       \
    if (!(cond)) {                                                           \
      printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                \
      g_failed = 1;                                                          \
    }                                                                        \
  } while (0)

/* 1. ping-pong yield exchange */
static int g_seq[8];
static int g_seq_n;
static void *yield_a(void *arg) {
  (void)arg;
  g_seq[g_seq_n++] = 1;
  co_yield_ct();
  g_seq[g_seq_n++] = 3;
  return NULL;
}

/* 2. per-coroutine specific values must not alias */
static pthread_key_t g_key;
static void *spec_w(void *arg) {
  long v = (long)arg;
  CHECK(co_setspecific(g_key, (void *)v) == 0);
  co_yield_ct(); /* let others set theirs; ours must survive */
  CHECK((long)co_getspecific(g_key) == v);
  return NULL;
}

/* 3. cond signal wakes waiter */
static co_cond_t *g_cond;
static int g_woke;
static void *waiter(void *arg) {
  (void)arg;
  co_cond_timedwait(g_cond, -1);
  g_woke = 1;
  return NULL;
}
static void *signaler(void *arg) {
  (void)arg;
  co_cond_signal(g_cond);
  return NULL;
}
/* Run the event loop until the waiter wakes (or the pass budget runs out).
 * co_cond_signal only queues the waiter on the epoll active list; the event
 * loop is what resumes it. Manually co_resume()ing the waiter would free the
 * cond item while it is still linked in pstActiveList (dangling node). */
static int stop_when_woke_or_budget(void *arg) {
  int *left = (int *)arg;
  if (g_woke) {
    return -1;
  }
  return (--*left <= 0) ? -1 : 0;
}

int main(void) {
  /* 1 */
  co_t *a, *b;
  co_create(&a, NULL, yield_a, NULL);
  co_create(&b, NULL, yield_a, NULL); /* same fn, offset writes */
  co_resume(a);
  g_seq[g_seq_n++] = 2;
  co_resume(b);
  g_seq[g_seq_n++] = 4;
  co_resume(a);
  co_resume(b);
  CHECK(g_seq_n == 6);
  CHECK(g_seq[0] == 1 && g_seq[1] == 2 && g_seq[2] == 1 && g_seq[3] == 4 &&
        g_seq[4] == 3 && g_seq[5] == 3);
  co_release(a);
  co_release(b);

  /* 2 */
  pthread_key_create(&g_key, NULL);
  co_t *s[4];
  for (long i = 0; i < 4; i++) {
    co_create(&s[i], NULL, spec_w, (void *)(i + 100));
  }
  for (int round = 0; round < 2; round++) {
    for (int i = 0; i < 4; i++) {
      co_resume(s[i]);
    }
  }
  for (int i = 0; i < 4; i++) {
    co_release(s[i]);
  }

  /* 3 */
  g_cond = co_cond_alloc();
  co_t *w, *sig;
  co_create(&w, NULL, waiter, NULL);
  co_create(&sig, NULL, signaler, NULL);
  co_resume(w);
  CHECK(!g_woke);
  co_resume(sig);
  int left = 16;
  co_eventloop_ct(stop_when_woke_or_budget, &left);
  CHECK(g_woke);
  /* a second pass must find an empty active list: if the signal path left a
   * freed cond item linked, the loop would pop and dereference it here */
  left = 1;
  co_eventloop_ct(stop_when_woke_or_budget, &left);
  co_release(w);
  co_release(sig);
  co_cond_free(g_cond);

  /* 4. share-stack alloc/free round trip (leak coverage under ASAN) */
  co_sharestack_t *ss = co_alloc_sharestack(2, 64 * 1024);
  co_free_sharestack(ss);

  if (g_failed) {
    printf("test_basic: FAIL\n");
    return 1;
  }
  printf("test_basic: PASS\n");
  return 0;
}
