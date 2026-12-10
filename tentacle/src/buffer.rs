use crate::channel::mpsc::Sender as PrioritySender;
use futures::channel::mpsc::Sender;
use std::{
    collections::VecDeque,
    task::{Context, Poll},
};

/// If the buffer unused capacity is greater than u8 max, shrink it
const BUF_SHRINK_THRESHOLD: usize = u8::MAX as usize;

pub enum SendResult {
    Ok,
    Pending,
    Disconnect,
}

pub enum BoundedSendResult<T> {
    Ok,
    Pending,
    Full(T),
    Disconnect(T),
}

pub struct PriorityBuffer<T> {
    sender: PrioritySender<T>,
    high_buffer: VecDeque<T>,
    normal_buffer: VecDeque<T>,
}

impl<T> PriorityBuffer<T> {
    pub fn new(sender: PrioritySender<T>) -> Self {
        PriorityBuffer {
            sender,
            high_buffer: VecDeque::default(),
            normal_buffer: VecDeque::default(),
        }
    }

    pub fn push_high(&mut self, item: T) {
        self.high_buffer.push_back(item)
    }

    pub fn push_normal(&mut self, item: T) {
        self.normal_buffer.push_back(item)
    }

    pub fn push_high_and_try_send_with_drop(
        &mut self,
        item: T,
        mut on_drop: impl FnMut(T),
    ) -> SendResult {
        if self.high_buffer.is_empty() {
            match self.sender.try_quick_send(item) {
                Ok(()) => return SendResult::Ok,
                Err(e) => {
                    if e.is_full() {
                        self.high_buffer.push_back(e.into_inner());
                        return SendResult::Pending;
                    } else {
                        on_drop(e.into_inner());
                        self.clear_with(on_drop);
                        return SendResult::Disconnect;
                    }
                }
            }
        }
        self.high_buffer.push_back(item);
        SendResult::Pending
    }

    pub fn push_high_front_and_try_send_with_drop(
        &mut self,
        item: T,
        mut on_drop: impl FnMut(T),
    ) -> SendResult {
        if self.high_buffer.is_empty() {
            match self.sender.try_quick_send(item) {
                Ok(()) => return SendResult::Ok,
                Err(e) => {
                    if e.is_full() {
                        self.high_buffer.push_front(e.into_inner());
                        return SendResult::Pending;
                    } else {
                        on_drop(e.into_inner());
                        self.clear_with(on_drop);
                        return SendResult::Disconnect;
                    }
                }
            }
        }
        self.high_buffer.push_front(item);
        SendResult::Pending
    }

    pub fn push_high_and_try_send_bounded(
        &mut self,
        item: T,
        max_buffered: usize,
        mut on_drop: impl FnMut(T),
    ) -> BoundedSendResult<T> {
        if self.high_buffer.is_empty() {
            match self.sender.try_quick_send(item) {
                Ok(()) => return BoundedSendResult::Ok,
                Err(e) => {
                    if e.is_full() {
                        if max_buffered > 0 {
                            self.high_buffer.push_back(e.into_inner());
                            return BoundedSendResult::Pending;
                        }
                        return BoundedSendResult::Full(e.into_inner());
                    } else {
                        self.clear_with(&mut on_drop);
                        return BoundedSendResult::Disconnect(e.into_inner());
                    }
                }
            }
        }
        if self.high_buffer.len() < max_buffered {
            self.high_buffer.push_back(item);
            BoundedSendResult::Pending
        } else {
            BoundedSendResult::Full(item)
        }
    }

    pub fn push_normal_and_try_send_bounded(
        &mut self,
        item: T,
        max_buffered: usize,
        mut on_drop: impl FnMut(T),
    ) -> BoundedSendResult<T> {
        if self.high_buffer.is_empty() && self.normal_buffer.is_empty() {
            match self.sender.try_send(item) {
                Ok(()) => return BoundedSendResult::Ok,
                Err(e) => {
                    if e.is_full() {
                        if max_buffered > 0 {
                            self.normal_buffer.push_back(e.into_inner());
                            return BoundedSendResult::Pending;
                        }
                        return BoundedSendResult::Full(e.into_inner());
                    } else {
                        self.clear_with(&mut on_drop);
                        return BoundedSendResult::Disconnect(e.into_inner());
                    }
                }
            }
        }
        if self.normal_buffer.len() < max_buffered {
            self.normal_buffer.push_back(item);
            BoundedSendResult::Pending
        } else {
            BoundedSendResult::Full(item)
        }
    }

    pub fn len(&self) -> usize {
        self.high_buffer.len() + self.normal_buffer.len()
    }

    #[cfg(test)]
    pub fn normal_len(&self) -> usize {
        self.normal_buffer.len()
    }

    #[cfg(test)]
    pub fn high_len(&self) -> usize {
        self.high_buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.high_buffer.is_empty() && self.normal_buffer.is_empty()
    }

    fn shrink_to_fit(&mut self) {
        if self.high_buffer.capacity() - self.high_buffer.len() > BUF_SHRINK_THRESHOLD {
            self.high_buffer.shrink_to_fit();
        }
        if self.normal_buffer.capacity() - self.normal_buffer.len() > BUF_SHRINK_THRESHOLD {
            self.normal_buffer.shrink_to_fit();
        }
    }

    pub fn try_send(&mut self, cx: &mut Context) -> SendResult {
        self.try_send_with_drop(cx, |_| {})
    }

    pub fn try_send_with_drop(
        &mut self,
        cx: &mut Context,
        mut on_drop: impl FnMut(T),
    ) -> SendResult {
        while let Some(event) = self.high_buffer.pop_front() {
            match self.sender.poll_quick_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Err(e) = self.sender.try_quick_send(event) {
                        if e.is_full() {
                            self.high_buffer.push_front(e.into_inner());
                            let _ignore = self.sender.poll_quick_ready(cx);
                            return SendResult::Pending;
                        } else {
                            on_drop(e.into_inner());
                            self.clear_with(on_drop);
                            return SendResult::Disconnect;
                        }
                    }
                }
                Poll::Pending => {
                    self.high_buffer.push_front(event);
                    return SendResult::Pending;
                }
                Poll::Ready(Err(_)) => {
                    on_drop(event);
                    self.clear_with(on_drop);
                    return SendResult::Disconnect;
                }
            }
        }
        while let Some(event) = self.normal_buffer.pop_front() {
            match self.sender.poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Err(e) = self.sender.try_send(event) {
                        if e.is_full() {
                            self.normal_buffer.push_front(e.into_inner());
                            let _ignore = self.sender.poll_ready(cx);
                            return SendResult::Pending;
                        } else {
                            on_drop(e.into_inner());
                            self.clear_with(on_drop);
                            return SendResult::Disconnect;
                        }
                    }
                }
                Poll::Pending => {
                    self.normal_buffer.push_front(event);
                    return SendResult::Pending;
                }
                Poll::Ready(Err(_)) => {
                    on_drop(event);
                    self.clear_with(on_drop);
                    return SendResult::Disconnect;
                }
            }
        }
        self.shrink_to_fit();
        SendResult::Ok
    }

    pub fn clear(&mut self) {
        self.high_buffer.clear();
        self.normal_buffer.clear();
    }

    pub fn clear_with(&mut self, mut on_drop: impl FnMut(T)) {
        while let Some(item) = self.high_buffer.pop_front() {
            on_drop(item);
        }
        while let Some(item) = self.normal_buffer.pop_front() {
            on_drop(item);
        }
    }

    pub fn retain_with(&mut self, mut keep: impl FnMut(&T) -> bool, mut on_drop: impl FnMut(T)) {
        let mut retained_high = VecDeque::with_capacity(self.high_buffer.len());
        while let Some(item) = self.high_buffer.pop_front() {
            if keep(&item) {
                retained_high.push_back(item);
            } else {
                on_drop(item);
            }
        }
        self.high_buffer = retained_high;

        let mut retained_normal = VecDeque::with_capacity(self.normal_buffer.len());
        while let Some(item) = self.normal_buffer.pop_front() {
            if keep(&item) {
                retained_normal.push_back(item);
            } else {
                on_drop(item);
            }
        }
        self.normal_buffer = retained_normal;
    }
}

pub struct Buffer<T> {
    sender: Sender<T>,
    buffer: VecDeque<T>,
}

impl<T> Buffer<T> {
    pub fn new(sender: Sender<T>) -> Self {
        Buffer {
            sender,
            buffer: VecDeque::default(),
        }
    }

    pub fn push(&mut self, item: T) {
        self.buffer.push_back(item)
    }

    pub fn push_and_try_send(&mut self, item: T) -> SendResult {
        if self.buffer.is_empty() {
            match self.sender.try_send(item) {
                Ok(()) => return SendResult::Ok,
                Err(e) => {
                    if e.is_full() {
                        self.buffer.push_back(e.into_inner());
                        return SendResult::Pending;
                    } else {
                        self.clear();
                        return SendResult::Disconnect;
                    }
                }
            }
        }
        self.buffer.push_back(item);
        SendResult::Pending
    }

    pub fn close_channel(&mut self) {
        self.sender.close_channel();
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    fn shrink_to_fit(&mut self) {
        if self.buffer.capacity() - self.buffer.len() > BUF_SHRINK_THRESHOLD {
            self.buffer.shrink_to_fit();
        }
    }

    pub fn try_send(&mut self, cx: &mut Context) -> SendResult {
        while let Some(event) = self.buffer.pop_front() {
            match self.sender.poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    if let Err(e) = self.sender.try_send(event) {
                        if e.is_full() {
                            self.buffer.push_front(e.into_inner());
                            let _ignore = self.sender.poll_ready(cx);
                            return SendResult::Pending;
                        } else {
                            self.clear();
                            return SendResult::Disconnect;
                        }
                    }
                }
                Poll::Pending => {
                    self.buffer.push_front(event);
                    return SendResult::Pending;
                }
                Poll::Ready(Err(_)) => {
                    self.clear();
                    return SendResult::Disconnect;
                }
            }
        }
        self.shrink_to_fit();
        SendResult::Ok
    }

    pub fn take(&mut self) -> (Sender<T>, VecDeque<T>) {
        (self.sender.clone(), ::std::mem::take(&mut self.buffer))
    }

    pub fn clear(&mut self) {
        self.buffer.clear()
    }
}

impl<T> Clone for Buffer<T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            buffer: Default::default(),
        }
    }
}

impl<T> Clone for PriorityBuffer<T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            high_buffer: Default::default(),
            normal_buffer: Default::default(),
        }
    }
}

#[cfg(test)]
mod test {
    use super::{Buffer, PriorityBuffer};
    use crate::channel::mpsc::channel as priority_channel;
    use futures::{StreamExt, channel::mpsc::channel, executor::block_on, future::poll_fn};
    use std::{
        collections::VecDeque,
        task::{Context, Poll},
    };

    #[test]
    fn test_priority_buffer() {
        let (tx, mut rx) = priority_channel::<u32>(1);
        let mut buffer = PriorityBuffer::new(tx);

        buffer.push_high(1);
        buffer.push_high(2);
        buffer.push_high(3);
        buffer.push_high(4);
        buffer.push_normal(5);
        buffer.push_normal(6);

        let send_1 = |cx: &mut Context<'_>| -> Poll<()> {
            buffer.try_send(cx);
            Poll::Ready(())
        };
        block_on(poll_fn(send_1));

        assert_eq!(buffer.high_buffer, VecDeque::from(vec![3, 4]));
        assert_eq!(buffer.normal_buffer, VecDeque::from(vec![5, 6]));

        let res: Vec<_> = block_on(async {
            let v1 = rx.next().await.unwrap().1;
            let v2 = rx.next().await.unwrap().1;
            vec![v1, v2]
        });

        assert_eq!(res, vec![1, 2]);

        let send_2 = |cx: &mut Context<'_>| -> Poll<()> {
            buffer.try_send(cx);
            Poll::Ready(())
        };
        block_on(poll_fn(send_2));

        assert!(buffer.high_buffer.is_empty());
        // With independent high/normal capacity, draining high_buffer allows
        // normal_buffer to enqueue into its own lane while receiver still
        // yields high-priority items (3, 4) before normal-priority items (5, 6).
        assert!(buffer.normal_buffer.is_empty());

        let res: Vec<_> = block_on(async {
            let v1 = rx.next().await.unwrap().1;
            let v2 = rx.next().await.unwrap().1;
            let v3 = rx.next().await.unwrap().1;
            let v4 = rx.next().await.unwrap().1;
            vec![v1, v2, v3, v4]
        });

        assert_eq!(res, vec![3, 4, 5, 6]);
    }

    #[test]
    fn test_buffer() {
        let (tx, mut rx) = channel::<u32>(1);
        let mut buffer = Buffer::new(tx);

        buffer.push(1);
        buffer.push(2);
        buffer.push(3);
        buffer.push(4);
        buffer.push(5);

        let send_1 = |cx: &mut Context<'_>| -> Poll<()> {
            buffer.try_send(cx);
            Poll::Ready(())
        };
        block_on(poll_fn(send_1));

        assert_eq!(buffer.buffer, VecDeque::from(vec![3, 4, 5]));

        let res: Vec<_> = block_on(async {
            let v1 = rx.next().await.unwrap();
            let v2 = rx.next().await.unwrap();
            vec![v1, v2]
        });

        assert_eq!(res, vec![1, 2]);

        let send_2 = |cx: &mut Context<'_>| -> Poll<()> {
            buffer.try_send(cx);
            Poll::Ready(())
        };
        block_on(poll_fn(send_2));

        assert_eq!(buffer.buffer, VecDeque::from(vec![5]));
    }
}
