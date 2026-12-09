//! Intrusive, address-ordered AVL index over free spans. No allocation or
//! syscall is needed while the owner lock is held. A subtree's maximum span
//! prunes runs of small holes, while address order gives exact neighbours
//! for coalescing and in-place growth. Live spans never contain tree links.
//!
//! - **Owner:** The service allocator owns every node; a node lives inside the
//!   free span it describes and nowhere else.
//! - **Boundary:** Span starts, sizes and neighbours come from the allocator's
//!   already-validated regions; this module trusts none of them to be mapped.
//! - **Lifecycle:** A span is inserted when freed or admitted, removed when
//!   allocated, and merged with address-adjacent neighbours; live spans never
//!   contain tree links.
//! - **Concurrency:** None of its own: every call is made under the allocator's
//!   metadata lock, so the index is never shared between threads unlocked.
//! - **Failure:** A request no span can satisfy returns `None`/`false` instead
//!   of fabricating memory; nothing here allocates or makes a syscall.
//! - **Forbidden:** Allocating, syscalls or lock re-entry from the tree, and
//!   calling it without the owner lock.
//! - **Evidence:** The unit tests in this file and the allocator contract
//!   evidence named in `allocator.rs`.

use core::{mem, ptr};

type Link = *mut Node;

#[repr(C)]
struct Node {
    left: Link,
    right: Link,
    size: usize,
    largest: usize,
    height: u8,
}

pub(super) const ALIGN: usize = mem::align_of::<Node>();
pub(super) const NODE_BYTES: usize = mem::size_of::<Node>();

#[derive(Clone, Copy)]
pub(super) struct Span {
    pub(super) start: usize,
    pub(super) size: usize,
}

pub(super) struct FreeSpans {
    root: Link,
}

impl FreeSpans {
    pub(super) const fn new() -> Self {
        Self {
            root: ptr::null_mut(),
        }
    }

    /// All traversals below require exclusive ownership of this tree's
    /// backing spans, including the in-band node headers.
    pub(super) unsafe fn first_fit<T>(
        &self,
        minimum: usize,
        mut test: impl FnMut(Span) -> Option<T>,
    ) -> Option<T> {
        find_fit(self.root, minimum, &mut test)
    }

    pub(super) unsafe fn size_at(&self, start: usize) -> Option<usize> {
        let mut p = self.root;
        while let Some(node) = p.as_ref() {
            match start.cmp(&(p as usize)) {
                core::cmp::Ordering::Less => p = node.left,
                core::cmp::Ordering::Greater => p = node.right,
                core::cmp::Ordering::Equal => return Some(node.size),
            }
        }
        None
    }

    /// Inserts a fresh span. No other node may overlap or touch it.
    pub(super) unsafe fn insert_disjoint(&mut self, start: usize, size: usize) {
        debug_assert!(size >= NODE_BYTES && size.is_multiple_of(ALIGN));
        debug_assert!(start.is_multiple_of(ALIGN));
        let node = start as Link;
        ptr::write(
            node,
            Node {
                left: ptr::null_mut(),
                right: ptr::null_mut(),
                size,
                largest: size,
                height: 1,
            },
        );
        self.root = insert(self.root, node);
    }

    /// The address must have a live free node. Returns with that node fully
    /// detached, so its storage can be used for an allocation immediately.
    pub(super) unsafe fn remove(&mut self, start: usize) {
        self.root = remove(self.root, start);
    }

    /// Publishes a freed or newly admitted span. Rejects an overlap before
    /// changing any tree link; otherwise merges its exact address neighbours.
    pub(super) unsafe fn add(&mut self, mut start: usize, mut size: usize) -> bool {
        let Some(end) = start.checked_add(size) else {
            return false;
        };
        let mut p = self.root;
        let mut prev = ptr::null_mut();
        let mut next = ptr::null_mut();
        while let Some(node) = p.as_ref() {
            if (p as usize) < start {
                prev = p;
                p = node.right;
            } else {
                next = p;
                p = node.left;
            }
        }
        let prev_end = prev.as_ref().map(|node| prev as usize + node.size);
        if prev_end.is_some_and(|before| before > start)
            || (!next.is_null() && (next as usize) < end)
        {
            return false;
        }
        if prev_end == Some(start) {
            start = prev as usize;
            size = end - start;
            self.remove(start);
        }
        if next as usize == end {
            size += (*next).size;
            self.remove(end);
        }
        self.insert_disjoint(start, size);
        true
    }

    #[cfg(test)]
    pub(super) unsafe fn walk_checked(&self, mut visit: impl FnMut(Span)) {
        unsafe fn walk(root: Link, visit: &mut impl FnMut(Span)) -> (u8, usize) {
            let Some(node) = root.as_ref() else {
                return (0, 0);
            };
            let (lh, lm) = walk(node.left, visit);
            visit(Span {
                start: root as usize,
                size: node.size,
            });
            let (rh, rm) = walk(node.right, visit);
            assert!(lh.abs_diff(rh) <= 1, "unbalanced free span index");
            assert_eq!(node.height, 1 + lh.max(rh));
            assert_eq!(node.largest, node.size.max(lm).max(rm));
            (node.height, node.largest)
        }
        walk(self.root, &mut visit);
    }
}

unsafe fn height(root: Link) -> u8 {
    root.as_ref().map_or(0, |node| node.height)
}

unsafe fn largest(root: Link) -> usize {
    root.as_ref().map_or(0, |node| node.largest)
}

unsafe fn update(root: Link) {
    (*root).height = 1 + height((*root).left).max(height((*root).right));
    (*root).largest = (*root)
        .size
        .max(largest((*root).left))
        .max(largest((*root).right));
}

unsafe fn left_rotate(root: Link) -> Link {
    let right = (*root).right;
    (*root).right = (*right).left;
    (*right).left = root;
    update(root);
    update(right);
    right
}

unsafe fn right_rotate(root: Link) -> Link {
    let left = (*root).left;
    (*root).left = (*left).right;
    (*left).right = root;
    update(root);
    update(left);
    left
}

unsafe fn balance(root: Link) -> Link {
    let (left, right) = ((*root).left, (*root).right);
    if height(left) > height(right) + 1 {
        if height((*left).right) > height((*left).left) {
            (*root).left = left_rotate(left);
        }
        right_rotate(root)
    } else if height(right) > height(left) + 1 {
        if height((*right).left) > height((*right).right) {
            (*root).right = right_rotate(right);
        }
        left_rotate(root)
    } else {
        update(root);
        root
    }
}

unsafe fn insert(root: Link, node: Link) -> Link {
    if root.is_null() {
        return node;
    }
    debug_assert_ne!(node, root);
    if (node as usize) < root as usize {
        (*root).left = insert((*root).left, node);
    } else {
        (*root).right = insert((*root).right, node);
    }
    balance(root)
}

unsafe fn detach_first(root: Link) -> (Link, Link) {
    if (*root).left.is_null() {
        return ((*root).right, root);
    }
    let (left, first) = detach_first((*root).left);
    (*root).left = left;
    (balance(root), first)
}

unsafe fn remove(root: Link, start: usize) -> Link {
    assert!(!root.is_null(), "removing an unowned free span");
    match start.cmp(&(root as usize)) {
        core::cmp::Ordering::Less => (*root).left = remove((*root).left, start),
        core::cmp::Ordering::Greater => (*root).right = remove((*root).right, start),
        core::cmp::Ordering::Equal => {
            let (left, right) = ((*root).left, (*root).right);
            if left.is_null() {
                return right;
            }
            if right.is_null() {
                return left;
            }
            // Move the replacement *node*, not its size or backing extent.
            let (right, successor) = detach_first(right);
            (*successor).left = left;
            (*successor).right = right;
            return balance(successor);
        }
    }
    balance(root)
}

unsafe fn find_fit<T>(
    root: Link,
    minimum: usize,
    test: &mut impl FnMut(Span) -> Option<T>,
) -> Option<T> {
    let node = root.as_ref()?;
    if node.largest < minimum {
        return None;
    }
    find_fit(node.left, minimum, test)
        .or_else(|| {
            (node.size >= minimum)
                .then(|| {
                    test(Span {
                        start: root as usize,
                        size: node.size,
                    })
                })
                .flatten()
        })
        .or_else(|| find_fit(node.right, minimum, test))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn fragmented_first_fit_prunes_small_holes_and_all_spans_coalesce() {
        let count = 2048;
        let small = NODE_BYTES;
        let large = small * 8;
        let bytes = count * small * 2 + large;
        let mut arena = std::vec![0_usize; bytes / ALIGN];
        let start = arena.as_mut_ptr() as usize;
        let mut free = FreeSpans::new();
        // SAFETY: all addresses are aligned subspans of arena; the gaps
        // modeled as live are not visible to the tree until explicitly freed.
        unsafe {
            for i in 0..count {
                assert!(free.add(start + i * 2 * small, small));
            }
            let tail = start + count * 2 * small;
            assert!(free.add(tail, large));
            assert!(!free.add(start, small));
            let mut inspected = 0;
            assert_eq!(
                free.first_fit(large, |span| {
                    inspected += 1;
                    Some(span.start)
                }),
                Some(tail)
            );
            assert_eq!(inspected, 1);
            free.walk_checked(|_| {});
            for i in (0..count).rev() {
                assert!(free.add(start + (i * 2 + 1) * small, small));
            }
            let mut nodes = 0;
            free.walk_checked(|span| {
                assert_eq!((span.start, span.size), (start, bytes));
                nodes += 1;
            });
            assert_eq!(nodes, 1);
        }
    }
}
