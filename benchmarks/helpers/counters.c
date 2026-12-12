#include <sys/types.h>
#include <sys/pmc.h>

#include <errno.h>
#include <pmc.h>
#include <unistd.h>

/* With cpu == -1 count one process, including synchronous kernel execution. */
int
allocate_event(const char *name, int pid, int cpu, pmc_id_t *id)
{
	if (pmc_init() < 0 ||
	    pmc_allocate(name, cpu < 0 ? PMC_MODE_TC : PMC_MODE_SC, 0,
		cpu < 0 ? PMC_CPU_ANY : cpu, id, 0) < 0)
		return (-1);
	if (cpu < 0 && pmc_attach(*id, pid) < 0) {
		int error = errno;
		pmc_release(*id);
		errno = error;
		return (-1);
	}
	return (0);
}

#if defined(__amd64__) || defined(__i386__)
#include <cpuid.h>
#endif
int
p_core(void)
{
#if defined(__amd64__) || defined(__i386__)
	unsigned a, b, c, d;
	return (
	    __get_cpuid_count(0x1a, 0, &a, &b, &c, &d) && (a >> 24) == 0x40);
#else
	return (0);
#endif
}
