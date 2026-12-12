/*
 * Process number limiting controller for cgroups.
 *
 * Used to allow a cgroup hierarchy to stop any new processes from fork()ing
 * after a certain limit is reached.
 *
 * Since it is trivial to hit the task limit without hitting any kmemcg limits
 * in place, PIDs are a fundamental resource. As such, PID exhaustion must be
 * preventable in the scope of a cgroup hierarchy by allowing resource limiting
 * of the number of tasks in a cgroup.
 *
 * In order to use the `pids` controller, set the maximum number of tasks in
 * pids.max (this is not available in the root cgroup for obvious reasons). The
 * number of processes currently in the cgroup is given by pids.current.
 * Organisational operations are not blocked by cgroup policies, so it is
 * possible to have pids.current > pids.max. However, it is not possible to
 * violate a cgroup policy through fork(). fork() will return -EAGAIN if forking
 * would cause a cgroup policy to be violated.
 *
 * To set a cgroup to have no limit, set pids.max to "max". This is the default
 * for all new cgroups (N.B. that PID limits are hierarchical, so the most
 * stringent limit in the hierarchy is followed).
 *
 * pids.current tracks all child cgroup hierarchies, so parent/pids.current is
 * a superset of parent/child/pids.current.
 *
 * On top of the standard hierarchical limit, the Huawei QoS extension keeps
 * tasks which were migrated into a cgroup together in a "group_pids" and
 * allows a separate soft/hard limit to be applied to such a group through
 * pids.group_limit. When a group crosses its soft limit userspace is notified
 * through pids.group_event.
 *
 * Copyright (C) 2015 Aleksa Sarai <cyphar@cyphar.com>
 *
 * This file is subject to the terms and conditions of version 2 of the GNU
 * General Public License.  See the file COPYING in the main directory of the
 * Linux distribution for more details.
 */

#include <linux/kernel.h>
#include <linux/threads.h>
#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/eventfd.h>
#include <linux/poll.h>
#include <linux/file.h>

#define PIDS_MAX (PID_MAX_LIMIT + 1ULL)
#define PIDS_MAX_STR "max"

struct group_pids {
	/* All the tasks in the same QoS group are in this list */
	struct list_head	head;
	/* Linked to the global group_pids_list */
	struct list_head	node;
	int64_t			soft_limit;
	int64_t			limit;

	atomic64_t		counter;
	int64_t			token;
	/* true: has signalled userspace about the soft limit */
	bool			signal;
};

struct pids_cgroup {
	struct cgroup_subsys_state	css;

	/*
	 * Use 64-bit types so that we can safely represent "max" as
	 * %PIDS_MAX = (%PID_MAX_LIMIT + 1).
	 */
	atomic64_t			counter;
	int64_t				limit;

	/* Huawei QoS group limits */
	int64_t				group_soft_limit;
	int64_t				group_limit;
	struct list_head		group_pids_list;
	int64_t				token;

	/* Handle for "pids.events" */
	struct cgroup_file		events_file;

	/* Number of times fork failed because limit was hit. */
	atomic64_t			events_limit;

	/* eventfd notifications for group soft limits */
	struct list_head		event_list;
	struct list_head		eventfd_list;
	spinlock_t			event_list_lock;
};

struct pids_event {
	struct eventfd_ctx	*efd;
	struct list_head	node;
};

static DEFINE_SPINLOCK(group_pids_lock);

/* Protected by cgroup_mutex */
static struct group_pids *tmp_gp;

static void pids_event(struct pids_cgroup *pids, struct group_pids *gp);

static struct pids_cgroup *css_pids(struct cgroup_subsys_state *css)
{
	return css ? container_of(css, struct pids_cgroup, css) : NULL;
}

static struct pids_cgroup *parent_pids(struct pids_cgroup *pids)
{
	return css_pids(pids->css.parent);
}

static int group_pids_try_charge(struct group_pids *gp, int num)
{
	int64_t new;

	if (!gp)
		return 0;

	new = atomic64_add_return(num, &gp->counter);
	if (new > gp->limit) {
		atomic64_add_negative(-num, &gp->counter);
		return -ENOMEM;
	}
	if (new > gp->soft_limit) {
		/* send a pid over soft limit event to user space */
		return -EDQUOT;
	}
	return 0;
}

static void group_pids_uncharge(struct group_pids *gp, int num)
{
	if (!gp)
		return;
	WARN_ON_ONCE(atomic64_add_negative(-num, &gp->counter));
}

static void group_pids_migrate(struct task_struct *tsk, struct group_pids *gp)
{
	struct group_pids *old_gp = tsk->group_pids;

	if (old_gp) {
		list_del(&tsk->group_pids_list);
		atomic64_dec(&old_gp->counter);

		if (list_empty(&old_gp->head)) {
			list_del(&old_gp->node);
			kfree(old_gp);
		}
	}

	list_add_tail(&tsk->group_pids_list, &gp->head);
	atomic64_inc(&gp->counter);
	tsk->group_pids = gp;
}

static int group_pids_max_show(struct seq_file *m, void *v)
{
	struct pids_cgroup *pids = css_pids(seq_css(m));
	struct group_pids *gp;
	struct task_struct *task;

	spin_lock(&group_pids_lock);

	list_for_each_entry(gp, &pids->group_pids_list, node) {
		WARN_ON(list_empty(&gp->head));

		task = list_first_entry(&gp->head, struct task_struct,
					group_pids_list);
		seq_printf(m, "%lld %lu %lld %lld %lld\n",
			   (long long)gp->token,
			   (long)task_tgid_vnr(task),
			   (long long)gp->soft_limit,
			   (long long)gp->limit,
			   (long long)atomic64_read(&gp->counter));
	}

	spin_unlock(&group_pids_lock);
	return 0;
}

static int group_pids_limit_show(struct seq_file *m, void *v)
{
	struct pids_cgroup *pids = css_pids(seq_css(m));

	seq_printf(m, "%lld,%lld\n",
		   (long long)pids->group_soft_limit,
		   (long long)pids->group_limit);
	return 0;
}

static ssize_t group_pids_limit_write(struct kernfs_open_file *of,
				      char *buf, size_t nbytes, loff_t off)
{
	struct pids_cgroup *pids = css_pids(of_css(of));
	struct group_pids *gp;
	int64_t soft_limit, max;

	if (sscanf(buf, "%lld,%lld", &soft_limit, &max) != 2)
		return -EINVAL;

	if (soft_limit < 0 || max < 0 || soft_limit > max)
		return -EINVAL;

	pids->group_soft_limit = soft_limit;
	pids->group_limit = max;

	spin_lock(&group_pids_lock);

	list_for_each_entry(gp, &pids->group_pids_list, node) {
		gp->soft_limit = soft_limit;
		gp->limit = max;
	}

	spin_unlock(&group_pids_lock);
	return nbytes;
}

static void pids_event(struct pids_cgroup *pids, struct group_pids *gp)
{
	struct pids_event *ev;

	if (!gp || gp->signal)
		return;

	spin_lock(&pids->event_list_lock);
	list_for_each_entry(ev, &pids->eventfd_list, node) {
		eventfd_signal(ev->efd, 1);
		gp->signal = true;
	}
	spin_unlock(&pids->event_list_lock);
}

static int group_pids_events_show(struct seq_file *m, void *v)
{
	struct pids_cgroup *pids = css_pids(seq_css(m));
	struct group_pids *gp;
	struct task_struct *task;
	int64_t count;

	spin_lock(&group_pids_lock);
	list_for_each_entry(gp, &pids->group_pids_list, node) {
		WARN_ON(list_empty(&gp->head));

		task = list_first_entry(&gp->head, struct task_struct,
					group_pids_list);

		count = atomic64_read(&gp->counter);
		if (count < gp->soft_limit)
			continue;

		seq_printf(m, "%lld %lu %lu %lld\n",
			   (long long)gp->token,
			   (long)task_tgid_vnr(task),
			   (long)from_kuid_munged(current_user_ns(),
						 task_uid(task)),
			   (long long)count);
	}
	spin_unlock(&group_pids_lock);
	return 0;
}

static struct cgroup_subsys_state *
pids_css_alloc(struct cgroup_subsys_state *parent)
{
	struct pids_cgroup *pids;

	pids = kzalloc(sizeof(struct pids_cgroup), GFP_KERNEL);
	if (!pids)
		return ERR_PTR(-ENOMEM);

	pids->limit = PIDS_MAX;
	pids->group_soft_limit = PIDS_MAX;
	pids->group_limit = PIDS_MAX;
	atomic64_set(&pids->counter, 0);
	atomic64_set(&pids->events_limit, 0);
	INIT_LIST_HEAD(&pids->group_pids_list);
	INIT_LIST_HEAD(&pids->event_list);
	INIT_LIST_HEAD(&pids->eventfd_list);
	spin_lock_init(&pids->event_list_lock);
	return &pids->css;
}

static void pids_css_free(struct cgroup_subsys_state *css)
{
	kfree(css_pids(css));
}

/**
 * pids_cancel - uncharge the local pid count
 * @pids: the pid cgroup state
 * @num: the number of pids to cancel
 *
 * This function will WARN if the pid count goes under 0, because such a case is
 * a bug in the pids controller proper.
 */
static void pids_cancel(struct pids_cgroup *pids, int num)
{
	/*
	 * A negative count (or overflow for that matter) is invalid,
	 * and indicates a bug in the `pids` controller proper.
	 */
	WARN_ON_ONCE(atomic64_add_negative(-num, &pids->counter));
}

/**
 * pids_uncharge - hierarchically uncharge the pid count
 * @pids: the pid cgroup state
 * @num: the number of pids to uncharge
 */
static void pids_uncharge(struct pids_cgroup *pids, int num)
{
	struct pids_cgroup *p;

	for (p = pids; parent_pids(p); p = parent_pids(p))
		pids_cancel(p, num);
}

/**
 * pids_charge - hierarchically charge the pid count
 * @pids: the pid cgroup state
 * @num: the number of pids to charge
 *
 * This function does *not* follow the pid limit set. It cannot fail and the new
 * pid count may exceed the limit. This is only used for reverting failed
 * attaches, where there is no other way out than violating the limit.
 */
static void pids_charge(struct pids_cgroup *pids, int num)
{
	struct pids_cgroup *p;

	for (p = pids; parent_pids(p); p = parent_pids(p))
		atomic64_add(num, &p->counter);
}

/**
 * pids_try_charge - hierarchically try to charge the pid count
 * @pids: the pid cgroup state
 * @num: the number of pids to charge
 *
 * This function follows the set limit. It will fail if the charge would cause
 * the new value to exceed the hierarchical limit. Returns 0 if the charge
 * succeeded, otherwise -EAGAIN.
 */
static int pids_try_charge(struct pids_cgroup *pids, int num)
{
	struct pids_cgroup *p, *q;

	for (p = pids; parent_pids(p); p = parent_pids(p)) {
		int64_t new = atomic64_add_return(num, &p->counter);

		/*
		 * Since new is capped to the maximum number of pid_t, if
		 * p->limit is %PIDS_MAX then we know that this test will never
		 * fail.
		 */
		if (new > p->limit)
			goto revert;
	}

	return 0;

revert:
	for (q = pids; q != p; q = parent_pids(q))
		pids_cancel(q, num);
	pids_cancel(p, num);

	return -EAGAIN;
}

static int pids_can_attach(struct cgroup_taskset *tset)
{
	struct task_struct *task;
	struct cgroup_subsys_state *dst_css;
	struct pids_cgroup *dst_pids;

	cgroup_taskset_first(tset, &dst_css);
	dst_pids = css_pids(dst_css);

	/*
	 * Prepare the QoS group the migrated tasks will belong to.  The
	 * cgroup lock serialises migrations, so a single scratch pointer
	 * is enough.
	 */
	WARN_ON(tmp_gp);
	tmp_gp = kzalloc(sizeof(*tmp_gp), GFP_KERNEL);
	if (!tmp_gp)
		return -ENOMEM;

	tmp_gp->token = dst_pids->token++;
	tmp_gp->soft_limit = dst_pids->group_soft_limit;
	tmp_gp->limit = dst_pids->group_limit;
	atomic64_set(&tmp_gp->counter, 0);
	INIT_LIST_HEAD(&tmp_gp->head);

	cgroup_taskset_for_each(task, dst_css, tset) {
		struct pids_cgroup *pids = css_pids(dst_css);
		struct cgroup_subsys_state *old_css;
		struct pids_cgroup *old_pids;

		/*
		 * No need to pin @old_css between here and cancel_attach()
		 * because cgroup core protects it from being freed before
		 * the migration completes or fails.
		 */
		old_css = task_css(task, pids_cgrp_id);
		old_pids = css_pids(old_css);

		pids_charge(pids, 1);
		pids_uncharge(old_pids, 1);
	}

	return 0;
}

static void pids_cancel_attach(struct cgroup_taskset *tset)
{
	struct task_struct *task;
	struct cgroup_subsys_state *dst_css;

	cgroup_taskset_for_each(task, dst_css, tset) {
		struct pids_cgroup *pids = css_pids(dst_css);
		struct cgroup_subsys_state *old_css;
		struct pids_cgroup *old_pids;

		old_css = task_css(task, pids_cgrp_id);
		old_pids = css_pids(old_css);

		pids_charge(old_pids, 1);
		pids_uncharge(pids, 1);
	}

	kfree(tmp_gp);
	tmp_gp = NULL;
}

static void pids_attach(struct cgroup_taskset *tset)
{
	struct task_struct *task;
	struct cgroup_subsys_state *css;
	struct pids_cgroup *pids;

	cgroup_taskset_first(tset, &css);
	pids = css_pids(css);

	spin_lock(&group_pids_lock);
	cgroup_taskset_for_each(task, css, tset)
		group_pids_migrate(task, tmp_gp);
	list_add(&tmp_gp->node, &pids->group_pids_list);
	spin_unlock(&group_pids_lock);

	tmp_gp = NULL;
}

/*
 * task_css_check(true) in pids_can_fork() and pids_cancel_fork() relies
 * on threadgroup_change_begin() held by the copy_process().
 */
static int pids_can_fork(struct task_struct *task)
{
	struct cgroup_subsys_state *css;
	struct pids_cgroup *pids;
	int err;

	css = task_css_check(current, pids_cgrp_id, true);
	pids = css_pids(css);
	err = pids_try_charge(pids, 1);
	if (err) {
		/* Only log the first time events_limit is incremented. */
		if (atomic64_inc_return(&pids->events_limit) == 1) {
			pr_info("cgroup: fork rejected by pids controller in ");
			pr_cont_cgroup_path(css->cgroup);
			pr_cont("\n");
		}
		cgroup_file_notify(&pids->events_file);
		return err;
	}

	spin_lock(&group_pids_lock);
	err = group_pids_try_charge(current->group_pids, 1);
	if (err == -ENOMEM) {
		pr_warn("Pid %d(%s) over pids cgroup hard_limit\n",
			task_tgid_vnr(current), current->comm);
		pids_uncharge(pids, 1);
	} else if (err == -EDQUOT) {
		pids_event(pids, current->group_pids);
		err = 0;
	}
	spin_unlock(&group_pids_lock);

	return err;
}

static void pids_cancel_fork(struct task_struct *task)
{
	struct cgroup_subsys_state *css;
	struct pids_cgroup *pids;

	css = task_css_check(current, pids_cgrp_id, true);
	pids = css_pids(css);
	pids_uncharge(pids, 1);

	spin_lock(&group_pids_lock);
	group_pids_uncharge(current->group_pids, 1);
	spin_unlock(&group_pids_lock);
}

static void pids_fork(struct task_struct *tsk)
{
	spin_lock(&group_pids_lock);
	if (current->group_pids) {
		tsk->group_pids = current->group_pids;
		list_add_tail(&tsk->group_pids_list,
			      &current->group_pids->head);
	}
	spin_unlock(&group_pids_lock);
}

static void pids_exit(struct task_struct *task)
{
	spin_lock(&group_pids_lock);

	if (task->group_pids) {
		atomic64_dec(&task->group_pids->counter);
		list_del(&task->group_pids_list);

		if (list_empty(&task->group_pids->head)) {
			list_del(&task->group_pids->node);
			kfree(task->group_pids);
		}
		task->group_pids = NULL;
	}

	spin_unlock(&group_pids_lock);
}

static void pids_free(struct task_struct *task)
{
	struct pids_cgroup *pids = css_pids(task_css(task, pids_cgrp_id));

	pids_uncharge(pids, 1);
}

static ssize_t pids_max_write(struct kernfs_open_file *of, char *buf,
			      size_t nbytes, loff_t off)
{
	struct cgroup_subsys_state *css = of_css(of);
	struct pids_cgroup *pids = css_pids(css);
	int64_t limit;
	int err;

	buf = strstrip(buf);
	if (!strcmp(buf, PIDS_MAX_STR)) {
		limit = PIDS_MAX;
		goto set_limit;
	}

	err = kstrtoll(buf, 0, &limit);
	if (err)
		return err;

	if (limit < 0 || limit >= PIDS_MAX)
		return -EINVAL;

set_limit:
	/*
	 * Limit updates don't need to be mutex'd, since it isn't
	 * critical that any racing fork()s follow the new limit.
	 */
	pids->limit = limit;
	return nbytes;
}

static int pids_max_show(struct seq_file *sf, void *v)
{
	struct cgroup_subsys_state *css = seq_css(sf);
	struct pids_cgroup *pids = css_pids(css);
	int64_t limit = pids->limit;

	if (limit >= PIDS_MAX)
		seq_printf(sf, "%s\n", PIDS_MAX_STR);
	else
		seq_printf(sf, "%lld\n", limit);

	return 0;
}

static s64 pids_current_read(struct cgroup_subsys_state *css,
			     struct cftype *cft)
{
	struct pids_cgroup *pids = css_pids(css);

	return atomic64_read(&pids->counter);
}

static int pids_events_show(struct seq_file *sf, void *v)
{
	struct pids_cgroup *pids = css_pids(seq_css(sf));

	seq_printf(sf, "max %lld\n", (s64)atomic64_read(&pids->events_limit));
	return 0;
}

/*
 * cgroup_event represents events which userspace want to receive.
 */
struct pids_cgroup_event {
	/*
	 * pids cgroup which the event belongs to.
	 */
	struct pids_cgroup *pids;
	/*
	 * eventfd to signal userspace about the event.
	 */
	struct eventfd_ctx *eventfd;
	/*
	 * Each of these stored in a list by the cgroup.
	 */
	struct list_head list;
	/*
	 * register_event() callback will be used to add new userspace
	 * waiter for changes related to this event.  Use eventfd_signal()
	 * on eventfd to send notification to userspace.
	 */
	int (*register_event)(struct pids_cgroup *pids,
			      struct eventfd_ctx *eventfd, const char *args);
	/*
	 * unregister_event() callback will be called when userspace closes
	 * the eventfd or on cgroup removing.  This callback must be set,
	 * if you want provide notification functionality.
	 */
	void (*unregister_event)(struct pids_cgroup *pids,
				 struct eventfd_ctx *eventfd);
	/*
	 * All fields below needed to unregister event when
	 * userspace closes eventfd.
	 */
	poll_table pt;
	wait_queue_head_t *wqh;
	wait_queue_t wait;
	struct work_struct remove;
};

static int pids_cgroup_usage_register_event(struct pids_cgroup *pids,
			    struct eventfd_ctx *eventfd, const char *args)
{
	struct pids_event *ev;

	ev = kzalloc(sizeof(*ev), GFP_KERNEL);
	if (!ev)
		return -ENOMEM;
	ev->efd = eventfd;

	spin_lock(&pids->event_list_lock);
	list_add(&ev->node, &pids->eventfd_list);
	spin_unlock(&pids->event_list_lock);

	return 0;
}

static void pids_cgroup_usage_unregister_event(struct pids_cgroup *pids,
			    struct eventfd_ctx *eventfd)
{
	struct pids_event *ev;

	spin_lock(&pids->event_list_lock);
	list_for_each_entry(ev, &pids->eventfd_list, node) {
		if (ev->efd != eventfd)
			continue;
		list_del(&ev->node);
		kfree(ev);
		break;
	}
	spin_unlock(&pids->event_list_lock);
}

/*
 * DO NOT USE IN NEW FILES.
 *
 * "cgroup.event_control" implementation.
 *
 * This is way over-engineered.  It tries to support fully configurable
 * events for each user.  Such level of flexibility is completely
 * unnecessary especially in the light of the planned unified hierarchy.
 *
 * Please deprecate this and replace with something simpler if at all
 * possible.
 */

/*
 * Unregister event and free resources.
 *
 * Gets called from workqueue.
 */
static void pids_event_remove(struct work_struct *work)
{
	struct pids_cgroup_event *event =
		container_of(work, struct pids_cgroup_event, remove);
	struct pids_cgroup *pids = event->pids;

	remove_wait_queue(event->wqh, &event->wait);

	event->unregister_event(pids, event->eventfd);

	/* Notify userspace the event is going away. */
	eventfd_signal(event->eventfd, 1);

	eventfd_ctx_put(event->eventfd);
	kfree(event);
	css_put(&pids->css);
}

/*
 * Gets called on POLLHUP on eventfd when user closes it.
 *
 * Called with wqh->lock held and interrupts disabled.
 */
static int pids_event_wake(wait_queue_t *wait, unsigned mode,
			    int sync, void *key)
{
	struct pids_cgroup_event *event =
		container_of(wait, struct pids_cgroup_event, wait);
	struct pids_cgroup *pids = event->pids;
	unsigned long flags = (unsigned long)key;

	if (flags & POLLHUP) {
		/*
		 * If the event has been detached at cgroup removal, we
		 * can simply return knowing the other side will cleanup
		 * for us.
		 *
		 * We can't race against event freeing since the other
		 * side will require wqh->lock via remove_wait_queue(),
		 * which we hold.
		 */
		spin_lock(&pids->event_list_lock);
		if (!list_empty(&event->list)) {
			list_del_init(&event->list);
			/*
			 * We are in atomic context, but cgroup_event_remove()
			 * may sleep, so we have to call it in workqueue.
			 */
			schedule_work(&event->remove);
		}
		spin_unlock(&pids->event_list_lock);
	}

	return 0;
}

static void pids_event_ptable_queue_proc(struct file *file,
		wait_queue_head_t *wqh, poll_table *pt)
{
	struct pids_cgroup_event *event =
		container_of(pt, struct pids_cgroup_event, pt);

	event->wqh = wqh;
	add_wait_queue(wqh, &event->wait);
}

/*
 * DO NOT USE IN NEW FILES.
 *
 * Parse input and register new cgroup event handler.
 *
 * Input must be in format '<event_fd> <control_fd> <args>'.
 * Interpretation of args is defined by control file implementation.
 */
static ssize_t pids_write_event_control(struct kernfs_open_file *of,
					 char *buf, size_t nbytes, loff_t off)
{
	struct cgroup_subsys_state *css = of_css(of);
	struct pids_cgroup *pids = css_pids(css);
	struct pids_cgroup_event *event;
	struct cgroup_subsys_state *cfile_css;
	unsigned int efd, cfd;
	struct fd efile;
	struct fd cfile;
	const char *name;
	char *endp;
	int ret;

	buf = strstrip(buf);

	efd = simple_strtoul(buf, &endp, 10);
	if (*endp != ' ')
		return -EINVAL;
	buf = endp + 1;

	cfd = simple_strtoul(buf, &endp, 10);
	if ((*endp != ' ') && (*endp != '\0'))
		return -EINVAL;
	buf = endp + 1;

	event = kzalloc(sizeof(*event), GFP_KERNEL);
	if (!event)
		return -ENOMEM;

	event->pids = pids;
	INIT_LIST_HEAD(&event->list);
	init_poll_funcptr(&event->pt, pids_event_ptable_queue_proc);
	init_waitqueue_func_entry(&event->wait, pids_event_wake);
	INIT_WORK(&event->remove, pids_event_remove);

	efile = fdget(efd);
	if (!efile.file) {
		ret = -EBADF;
		goto out_kfree;
	}

	event->eventfd = eventfd_ctx_fileget(efile.file);
	if (IS_ERR(event->eventfd)) {
		ret = PTR_ERR(event->eventfd);
		goto out_put_efile;
	}

	cfile = fdget(cfd);
	if (!cfile.file) {
		ret = -EBADF;
		goto out_put_eventfd;
	}

	/* the process need read permission on control file */
	/* AV: shouldn't we check that it's been opened for read instead? */
	ret = inode_permission(file_inode(cfile.file), MAY_READ);
	if (ret < 0)
		goto out_put_cfile;

	/*
	 * Determine the event callbacks and set them in @event.  This used
	 * to be done via struct cftype but cgroup core no longer knows
	 * about these events.  The following is crude but the whole thing
	 * is for compatibility anyway.
	 *
	 * DO NOT ADD NEW FILES.
	 */
	name = cfile.file->f_path.dentry->d_name.name;

	if (!strcmp(name, "pids.group_event")) {
		event->register_event = pids_cgroup_usage_register_event;
		event->unregister_event = pids_cgroup_usage_unregister_event;
	} else {
		ret = -EINVAL;
		goto out_put_cfile;
	}

	/*
	 * Verify @cfile should belong to @css.  Also, remaining events are
	 * automatically removed on cgroup destruction but the removal is
	 * asynchronous, so take an extra ref on @css.
	 */
	cfile_css = css_tryget_online_from_dir(cfile.file->f_path.dentry->d_parent,
					       &pids_cgrp_subsys);
	ret = -EINVAL;
	if (IS_ERR(cfile_css))
		goto out_put_cfile;
	if (cfile_css != css) {
		css_put(cfile_css);
		goto out_put_cfile;
	}

	ret = event->register_event(pids, event->eventfd, buf);
	if (ret)
		goto out_put_css;

	efile.file->f_op->poll(efile.file, &event->pt);

	spin_lock(&pids->event_list_lock);
	list_add(&event->list, &pids->event_list);
	spin_unlock(&pids->event_list_lock);

	fdput(cfile);
	fdput(efile);

	return nbytes;

out_put_css:
	css_put(css);
out_put_cfile:
	fdput(cfile);
out_put_eventfd:
	eventfd_ctx_put(event->eventfd);
out_put_efile:
	fdput(efile);
out_kfree:
	kfree(event);

	return ret;
}

static void pids_css_offline(struct cgroup_subsys_state *css)
{
	struct pids_cgroup *pids = css_pids(css);
	struct pids_cgroup_event *event, *tmp;

	/*
	 * Unregister events and notify userspace.
	 * Notify userspace about cgroup removing only after rmdir of cgroup
	 * directory to avoid race between userspace and kernelspace.
	 */
	spin_lock(&pids->event_list_lock);
	list_for_each_entry_safe(event, tmp, &pids->event_list, list) {
		list_del_init(&event->list);
		schedule_work(&event->remove);
	}
	spin_unlock(&pids->event_list_lock);
}

static struct cftype pids_legacy_files[] = {
	{
		.name = "max",
		.write = pids_max_write,
		.seq_show = pids_max_show,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "current",
		.read_s64 = pids_current_read,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "events",
		.seq_show = pids_events_show,
		.file_offset = offsetof(struct pids_cgroup, events_file),
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "group_limit",
		.seq_show = group_pids_limit_show,
		.write = group_pids_limit_write,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "group_tasks",
		.seq_show = group_pids_max_show,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "cgroup.event_control",		/* XXX: for compat */
		.write = pids_write_event_control,
		.flags = CFTYPE_NO_PREFIX | CFTYPE_WORLD_WRITABLE,
	},
	{
		.name = "group_event",
		.seq_show = group_pids_events_show,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{ }	/* terminate */
};

static struct cftype pids_files[] = {
	{
		.name = "max",
		.write = pids_max_write,
		.seq_show = pids_max_show,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "current",
		.read_s64 = pids_current_read,
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{
		.name = "events",
		.seq_show = pids_events_show,
		.file_offset = offsetof(struct pids_cgroup, events_file),
		.flags = CFTYPE_NOT_ON_ROOT,
	},
	{ }	/* terminate */
};

struct cgroup_subsys pids_cgrp_subsys = {
	.css_alloc	= pids_css_alloc,
	.css_offline	= pids_css_offline,
	.css_free	= pids_css_free,
	.can_attach	= pids_can_attach,
	.cancel_attach	= pids_cancel_attach,
	.attach		= pids_attach,
	.can_fork	= pids_can_fork,
	.cancel_fork	= pids_cancel_fork,
	.fork		= pids_fork,
	.exit		= pids_exit,
	.free		= pids_free,
	.legacy_cftypes	= pids_legacy_files,
	.dfl_cftypes	= pids_files,
};
