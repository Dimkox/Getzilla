-- Pages of lifecycle events share the task journal; legacy event reads keep their original order.
CREATE INDEX task_events_product_lifecycle_v1
    ON factory.task_events (task_id, event_sequence)
    WHERE action = 'product.transition.v1';
